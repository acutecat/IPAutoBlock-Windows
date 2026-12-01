"""IP 自动封锁 —— 核心逻辑

包含：配置存储、Windows 防火墙规则、安全日志（4625/4771）监视、
拒绝服务（DoS）连接检测、封锁到期清理。
全部依赖 Python 标准库，便于 PyInstaller 打包为单文件 exe。
"""
from __future__ import annotations

import copy
import ctypes
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

RULE_BLOCK_IN = "IPAutoBlock_Block_In"
RULE_BLOCK_OUT = "IPAutoBlock_Block_Out"
BLOCK_RULE_NAMES = (RULE_BLOCK_IN, RULE_BLOCK_OUT)
LEGACY_RULE_PREFIXES = ("IPAutoBlock_In_", "IPAutoBlock_Out_")
CREATE_NO_WINDOW = 0x08000000
MUTEX_NAME = "Global\\IPAutoBlock.SingleInstance"

DEFAULT_CONFIG = {
    "auto": {"enabled": True, "attempts": 10, "minutes": 5, "expiry": True,
             "days": 1},
    "dos": {"enabled": False, "interface": "", "threshold": 100, "block_minutes": 30},
    "allow": [],
    "block": [],
    "autostart": False,
}


# ---------------------------------------------------------------- 基础工具
def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "gbk", "cp936", "latin-1"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", "replace")


def system_exe(name: str) -> str:
    """返回系统程序的绝对路径，避免依赖 PATH。"""
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidates = []
    if name.lower() == "powershell":
        candidates.append(root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")
    for folder in ("System32", "Sysnative"):
        candidates.append(root / folder / (name + ".exe"))
    for path in candidates:
        if path.exists():
            return str(path)
    found = shutil.which(name)
    return found or name


def run_hidden(args, timeout: int = 30):
    """隐藏窗口执行命令，返回 (returncode, 输出文本)。"""
    try:
        cp = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        return 127, "找不到命令：" + str(args[0])
    except subprocess.TimeoutExpired:
        return 124, "命令执行超时"
    except Exception as exc:                                    # pragma: no cover
        return 1, str(exc)
    return cp.returncode, (_decode(cp.stdout) + _decode(cp.stderr)).strip()


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """以管理员身份重新启动本程序。"""
    try:
        if getattr(sys, "frozen", False):
            target = sys.executable
            params = ""
        else:
            target = sys.executable
            params = '"%s"' % os.path.abspath(sys.argv[0])
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", target, params, None, 1)
        return int(rc) > 32
    except Exception:
        return False


def app_dir() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home())
    p = Path(base) / "IPAutoBlock"
    p.mkdir(parents=True, exist_ok=True)
    return p


LOG_DIR = app_dir() / "logs"
CONFIG_FILE = app_dir() / "config.json"
BACKUP_DIR = app_dir() / "backups"


def now_str(fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    return datetime.now().strftime(fmt)


def human_duration(minutes: int) -> str:
    """把分钟数写成便于阅读的 30 分钟 / 6 小时 / 30 天。"""
    minutes = max(0, int(round(minutes)))
    if minutes < 60:
        return "%d 分钟" % minutes
    if minutes % 1440 == 0:
        return "%d 天" % (minutes // 1440)
    if minutes % 60 == 0:
        return "%d 小时" % (minutes // 60)
    return "%d 分钟" % minutes


# ---------------------------------------------------------------- 地址处理
class AddrError(ValueError):
    pass


def normalize_addr(text: str) -> str:
    """校验并规范化单个 IP / 网段 / IP 范围。"""
    s = (text or "").strip().replace(" ", "")
    if not s:
        raise AddrError("请输入 IP 地址")
    if "-" in s and "/" not in s:
        parts = s.split("-")
        if len(parts) != 2:
            raise AddrError("IP 范围格式应为：起始地址-结束地址")
        try:
            a = ipaddress.ip_address(parts[0])
            b = ipaddress.ip_address(parts[1])
        except ValueError:
            raise AddrError("IP 地址格式不正确")
        if a.version != b.version:
            raise AddrError("IP 范围两端的地址版本不一致")
        if int(a) > int(b):
            raise AddrError("IP 范围的起始地址不能大于结束地址")
        return "%s-%s" % (a, b)
    if "/" in s:
        try:
            return str(ipaddress.ip_network(s, strict=False))
        except ValueError:
            raise AddrError("网段格式不正确，例如 192.168.1.0/24")
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        raise AddrError("IP 地址格式不正确")


def addr_contains(entry: str, ip: str) -> bool:
    """判断单条名单记录是否覆盖某个 IP。"""
    try:
        target = ipaddress.ip_address(ip)
    except ValueError:
        return False
    try:
        if "-" in entry and "/" not in entry:
            a, b = entry.split("-")
            return int(ipaddress.ip_address(a)) <= int(target) <= int(ipaddress.ip_address(b))
        if "/" in entry:
            return target in ipaddress.ip_network(entry, strict=False)
        return ipaddress.ip_address(entry) == target
    except ValueError:
        return False


# ---------------------------------------------------------------- 配置存储
def _merge(base, patch):
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


class Store:
    def __init__(self):
        self.lock = threading.RLock()
        self.path = CONFIG_FILE
        self.backup_path = CONFIG_FILE.with_name("config.json.bak")
        self.load_note = ""
        self.snapshot_backup()
        self.data = self._load()

    # ---- 备份 ----
    def snapshot_backup(self):
        """每次启动把当前配置留一份快照，最多保留 10 份，防止升级/误操作丢配置。"""
        if os.environ.get("IPAB_NO_BACKUP") == "1":
            return
        try:
            if not self.path.exists():
                return
            raw = self.path.read_bytes()
            json.loads(raw.decode("utf-8"))
            BACKUP_DIR.mkdir(parents=True, exist_ok=True)
            target = BACKUP_DIR / ("config-%s.json" % now_str("%Y%m%d-%H%M%S"))
            if not target.exists():
                target.write_bytes(raw)
            for old in sorted(BACKUP_DIR.glob("config-*.json"))[:-10]:
                try:
                    old.unlink()
                except OSError:
                    pass
        except Exception:
            pass

    def _load(self):
        for candidate in (self.path, self.backup_path):
            try:
                raw = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    base = copy.deepcopy(DEFAULT_CONFIG)
                    _merge(base, raw)
                    for key in ("allow", "block"):
                        if not isinstance(base.get(key), list):
                            base[key] = []
                    # 1.1 起不再保存每 IP 规则名，升级时丢弃旧字段
                    base.pop("rules", None)
                    # 统一按天保存；旧配置只有 expiry_minutes 时换算成天数
                    raw_auto = raw.get("auto") if isinstance(raw.get("auto"), dict) else {}
                    if "days" not in raw_auto:
                        if "expiry_minutes" in raw_auto:
                            try:
                                mins = max(1, int(raw_auto.get("expiry_minutes") or 1))
                            except (TypeError, ValueError):
                                mins = 1440
                            base["auto"]["days"] = max(1, (mins + 1439) // 1440)
                        else:
                            base["auto"]["days"] = 1
                    base["auto"].pop("expiry_minutes", None)
                    if candidate != self.path:
                        self.load_note = "主配置无法读取，已从 config.json.bak 恢复"
                    return base
            except Exception:
                continue
        return copy.deepcopy(DEFAULT_CONFIG)

    @property
    def cfg(self):
        with self.lock:
            return copy.deepcopy(self.data)

    def save(self):
        with self.lock:
            text = json.dumps(self.data, ensure_ascii=False, indent=2)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(text, encoding="utf-8")
            try:
                json.loads(self.path.read_text(encoding="utf-8"))
                shutil.copyfile(self.path, self.backup_path)
            except Exception:
                pass
            os.replace(tmp, self.path)

    def reload(self):
        with self.lock:
            self.data = self._load()
            return copy.deepcopy(self.data)

    # ---- 名单 ----
    def find_entry(self, kind: str, addr: str):
        with self.lock:
            for item in self.data[kind]:
                if item.get("addr") == addr:
                    return copy.deepcopy(item)
        return None

    def add_entry(self, kind: str, entry: dict):
        with self.lock:
            if any(x.get("addr") == entry["addr"] for x in self.data[kind]):
                return False
            self.data[kind].append(entry)
            self.save()
            return True

    def remove_entry(self, kind: str, addr: str):
        with self.lock:
            before = len(self.data[kind])
            self.data[kind] = [x for x in self.data[kind] if x.get("addr") != addr]
            changed = len(self.data[kind]) != before
            if changed:
                self.save()
            return changed

    def update_entry(self, kind: str, addr: str, **fields):
        with self.lock:
            for item in self.data[kind]:
                if item.get("addr") == addr:
                    item.update(fields)
                    self.save()
                    return True
        return False

    def add_entries(self, kind: str, entries):
        """批量追加名单记录，只写一次配置文件。返回实际新增的记录。"""
        with self.lock:
            added = []
            for entry in entries:
                if any(x.get("addr") == entry.get("addr") for x in self.data[kind]):
                    continue
                self.data[kind].append(entry)
                added.append(copy.deepcopy(entry))
            if added:
                self.save()
            return added

    def remove_entries(self, kind: str, addrs):
        """批量移除名单记录，只写一次配置文件。返回实际移除的记录。"""
        with self.lock:
            targets = set(addrs)
            removed = [x for x in self.data[kind] if x.get("addr") in targets]
            if removed:
                self.data[kind] = [x for x in self.data[kind] if x.get("addr") not in targets]
                self.save()
            return [copy.deepcopy(x) for x in removed]


# ---------------------------------------------------------------- 防火墙
def _ps_literal(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _firewall_script(lines) -> str:
    head = ["$ErrorActionPreference = 'Stop'"]
    return "\n".join(head + list(lines)) + "\n"


def _run_ps_script(script: str, timeout: int = 180):
    """把 PowerShell 写入临时 .ps1 再执行，避免地址多时命令行超长。"""
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False,
                                         encoding="utf-8-sig") as fh:
            fh.write(script)
            path = fh.name
        rc, out = run_hidden([
            system_exe("powershell"), "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-File", path,
        ], timeout=timeout)
        return rc == 0, out
    except Exception as exc:                                      # pragma: no cover
        return False, str(exc)
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def firewall_remove_block_rules():
    """删除两条合并规则；用于封锁名单为空时清空作用域。"""
    names = ", ".join(_ps_literal(n) for n in BLOCK_RULE_NAMES)
    script = _firewall_script([
        "Remove-NetFirewallRule -Name @(%s) -ErrorAction SilentlyContinue" % names,
    ])
    return _run_ps_script(script, timeout=60)


def firewall_set_scope(addrs):
    """把封锁名单整体写进两条固定规则的作用域。

    Windows 防火墙一条规则只能覆盖一个方向，因此固定为入站/出站两条；
    规则数量恒为 2，新增封锁、手动解封、到期解封都只改 RemoteAddress。
    """
    addrs = list(dict.fromkeys(str(a) for a in (addrs or []) if a))
    if not addrs:
        return firewall_remove_block_rules()
    ips = ",\n".join("    " + _ps_literal(a) for a in addrs)
    specs = (
        (RULE_BLOCK_IN, "Inbound"),
        (RULE_BLOCK_OUT, "Outbound"),
    )
    lines = [
        "$ips = @(",
        ips,
        ")",
        "$specs = @(",
        "  @{ Name = %s; Direction = 'Inbound' }," % _ps_literal(specs[0][0]),
        "  @{ Name = %s; Direction = 'Outbound' }" % _ps_literal(specs[1][0]),
        ")",
        "$names = @(%s, %s)" % (_ps_literal(specs[0][0]), _ps_literal(specs[1][0])),
        "$existing = @(Get-NetFirewallRule -Name $names -ErrorAction SilentlyContinue)",
        "if ($existing.Count -eq 2) {",
        "  Set-NetFirewallRule -Name $names -Enabled True -Action Block -Profile Any "
        "-RemoteAddress $ips",
        "} else {",
        "  foreach ($spec in $specs) {",
        "    $rule = Get-NetFirewallRule -Name $spec.Name -ErrorAction SilentlyContinue "
        "| Select-Object -First 1",
        "    if ($rule) {",
        "      Set-NetFirewallRule -Name $rule.Name -Enabled True -Direction $spec.Direction "
        "-Action Block -Profile Any -RemoteAddress $ips",
        "    } else {",
        "      New-NetFirewallRule -Name $spec.Name -DisplayName $spec.Name "
        "-Direction $spec.Direction -Action Block -Enabled True -Profile Any "
        "-RemoteAddress $ips | Out-Null",
        "    }",
        "  }",
        "}",
    ]
    return _run_ps_script(_firewall_script(lines), timeout=240)


def firewall_delete_rules(names):
    """批量删除指定规则，用于升级后清理旧版按 IP 生成的规则。

    Remove-NetFirewallRule 一次传 400 个 DisplayName 会报“配额违规”，
    因此按 200 条一批执行。
    """
    names = [str(n) for n in names if n]
    if not names:
        return True, ""
    for start in range(0, len(names), 200):
        chunk = names[start:start + 200]
        script = _firewall_script([
            "$names = @(%s)" % ", ".join(_ps_literal(n) for n in chunk),
            "Remove-NetFirewallRule -DisplayName $names -ErrorAction Stop",
        ])
        ok, msg = _run_ps_script(script, timeout=240)
        if not ok:
            return False, msg
    return True, ""


def firewall_list_our_rules():
    """枚举本工具创建的防火墙规则名。"""
    rc, out = run_hidden([
        system_exe("powershell"), "-NoProfile", "-NonInteractive", "-Command",
        "Get-NetFirewallRule -DisplayName 'IPAutoBlock_*' -ErrorAction SilentlyContinue | "
        "ForEach-Object { $_.DisplayName }",
    ], timeout=45)
    names = set()
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("IPAutoBlock_"):
            names.add(line)
    return names


def firewall_rules_detail():
    """返回 {规则名: 远端地址}。

    使用 netsh 一次读取全部规则，避免逐条调用 Get-NetFirewallAddressFilter
    在规则很多时超时（764 条约 0.7 秒）。
    """
    rc, out = run_hidden([
        system_exe("netsh"), "advfirewall", "firewall", "show", "rule", "name=all",
    ], timeout=120)
    detail = {}
    name = ""
    for raw in out.splitlines():
        line = raw.strip().replace("：", ":")
        # netsh 的中英文标签空格不一致（Remote IP / 远程IP / 远程 IP），统一去掉空白再匹配
        compact = re.sub(r"\s+", "", line).lower()
        if compact.startswith("rulename:") or compact.startswith("规则名称:"):
            name = line.split(":", 1)[1].strip()
            if name:
                detail.setdefault(name, "")
            continue
        if name and (compact.startswith("remoteip:") or compact.startswith("远程ip:")):
            value = line.split(":", 1)[1].strip()
            if value:
                old = detail.get(name, "")
                detail[name] = (old + "," + value) if old else value
    return {k: v for k, v in detail.items() if k.startswith("IPAutoBlock_")}


def split_remote_addresses(value):
    """拆分 netsh 的 RemoteIP 列表，规范 /32、/128 并返回 (有效, 无效)。"""
    valid = []
    invalid = []
    for part in str(value or "").split(","):
        raw = part.strip()
        if not raw:
            continue
        try:
            addr = normalize_addr(raw)
        except AddrError:
            invalid.append(raw)
            continue
        if addr.endswith("/128"):
            addr = addr[:-4]
        elif addr.endswith("/32"):
            try:
                if ipaddress.ip_address(addr[:-3]).version == 4:
                    addr = addr[:-3]
            except ValueError:
                pass
        valid.append(addr)
    return valid, invalid


def is_legacy_rule_name(name: str) -> bool:
    return any(str(name).startswith(prefix) for prefix in LEGACY_RULE_PREFIXES)


# ---------------------------------------------------------------- 安全日志
_EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.S)
_TIME_RE = re.compile(r"<TimeCreated[^>]*SystemTime=['\"]([^'\"]+)['\"]")
_ID_RE = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
_RID_RE = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
_DATA_RE = re.compile(r"<Data\s+Name=['\"]([^'\"]+)['\"]\s*>([^<]*)</Data>")


def parse_system_time(value: str) -> datetime:
    ts = value.strip().rstrip("Z")
    if "." in ts:
        head, frac = ts.split(".", 1)
        frac = re.sub(r"[^0-9]", "", frac)[:6].ljust(6, "0")
        ts = head + "." + frac
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone()


def parse_security_events(xml_text: str):
    """解析 wevtutil 输出的 XML，返回 [{record_id, time, event_id, ip, user, logon_type}]"""
    events = []
    for blob in _EVENT_RE.findall(xml_text):
        m_time = _TIME_RE.search(blob)
        m_id = _ID_RE.search(blob)
        m_rid = _RID_RE.search(blob)
        if not (m_time and m_id and m_rid):
            continue
        data = dict(_DATA_RE.findall(blob))
        try:
            when = parse_system_time(m_time.group(1))
        except Exception:
            continue
        ip = (data.get("IpAddress") or "").strip()
        if not ip or ip == "-":
            continue
        events.append({
            "record_id": int(m_rid.group(1)),
            "time": when,
            "event_id": int(m_id.group(1)),
            "ip": ip,
            "user": (data.get("TargetUserName") or data.get("TargetUser") or "").strip(),
            "logon_type": (data.get("LogonType") or "").strip(),
        })
    events.sort(key=lambda e: e["record_id"])
    return events


def failures_xpath(minutes: int = 0) -> str:
    """构造登录失败事件的 XPath；minutes > 0 时只取最近 N 分钟。"""
    cond = "EventID=4625 or EventID=4771"
    if minutes and minutes > 0:
        cond = "(%s) and TimeCreated[timediff(@SystemTime) <= %d]" % (cond, int(minutes) * 60000)
    return "*[System[%s]]" % cond


def query_failures(minutes: int = 1440, limit: int = 2000, path: str = ""):
    """读取登录失败事件（4625 / 4771）。

    path 为空时读取活动的 Security 日志（需要管理员权限），
    否则读取 .evtx 文件副本（用 wevtutil /lf:true）。
    返回 (rc, events, error)，events 按时间倒序，最新在前。
    """
    exe = system_exe("wevtutil")
    cmd = [exe, "qe", path, "/lf:true"] if path else [exe, "qe", "Security"]
    cmd += ["/q:" + failures_xpath(minutes), "/rd:true", "/f:xml", "/c:%d" % max(1, int(limit))]
    rc, out = run_hidden(cmd, timeout=60)
    if rc != 0:
        first = out.strip().splitlines()[0].strip() if out.strip() else ""
        return rc, [], first or ("wevtutil 返回错误码 %d" % rc)
    events = parse_security_events(out)
    if minutes and minutes > 0:
        cutoff = datetime.now().astimezone() - timedelta(minutes=minutes)
        events = [e for e in events if e["time"] >= cutoff]
    events.sort(key=lambda e: e["time"], reverse=True)
    return 0, events, ""


def failure_summary(events) -> list:
    """按来源 IP 汇总失败次数，返回 [{ip, count, users, first, last}]，次数多的在前。"""
    stat = {}
    for ev in events:
        item = stat.setdefault(ev["ip"], {"ip": ev["ip"], "count": 0, "users": set(),
                                          "first": ev["time"], "last": ev["time"]})
        item["count"] += 1
        if ev.get("user"):
            item["users"].add(ev["user"])
        if ev["time"] < item["first"]:
            item["first"] = ev["time"]
        if ev["time"] > item["last"]:
            item["last"] = ev["time"]
    rows = sorted(stat.values(), key=lambda x: (-x["count"], -x["last"].timestamp()))
    for row in rows:
        row["users"] = sorted(row["users"])
    return rows


class SecurityWatcher(threading.Thread):
    """轮询 Windows 安全日志中的登录失败事件（4625 / 4771）。"""

    def __init__(self, manager):
        super().__init__(daemon=True, name="SecurityWatcher")
        self.mgr = manager
        self.stop_event = threading.Event()
        self.wake = threading.Event()
        self.last_record_id = None
        self._last_warn = 0.0

    def run(self):
        while not self.stop_event.is_set():
            cfg = self.mgr.store.cfg["auto"]
            if cfg.get("enabled"):
                self.poll()
                wait = 6
            else:
                wait = 20
            self.wake.wait(wait)
            self.wake.clear()

    def poll(self):
        cfg = self.mgr.store.cfg["auto"]
        minutes = max(10, int(cfg.get("minutes") or 5) * 2)
        rc, out = run_hidden([
            system_exe("wevtutil"), "qe", "Security",
            "/q:" + failures_xpath(minutes),
            "/rd:true", "/f:xml", "/c:2000",
        ], timeout=45)
        self.mgr.last_check = datetime.now()
        if rc != 0:
            now = time.time()
            if now - self._last_warn > 300:
                self._last_warn = now
                self.mgr.log("[警告] 读取安全日志失败（需以管理员身份运行）：%s"
                             % (out.splitlines()[0] if out else rc))
            return
        events = parse_security_events(out)
        if not events:
            if self.last_record_id is None:
                self.last_record_id = 0
                self.mgr.log("[信息] 已连接安全日志，最近 %d 分钟内没有登录失败记录" % minutes)
            return
        if self.last_record_id is None:
            self.last_record_id = events[-1]["record_id"]
            self.backfill(events, minutes)
            return
        if events[-1]["record_id"] < self.last_record_id:
            # 日志被清空或轮转，重新建立基线
            self.last_record_id = events[-1]["record_id"]
            self.mgr.log("[信息] 安全日志已轮转，重新建立监视基线")
            return
        fresh = [e for e in events if e["record_id"] > self.last_record_id]
        if not fresh:
            return
        self.last_record_id = fresh[-1]["record_id"]
        for e in fresh:
            self.mgr.on_failed_login(e["ip"], e["time"], e["user"], e["logon_type"], e["event_id"])
        self.mgr.notify_change()

    def backfill(self, events, minutes):
        """首次连接时把统计窗口内已发生的失败事件计入，避免"重启后看不到之前的攻击"。"""
        cutoff = datetime.now().astimezone() - timedelta(minutes=minutes)
        hist = [e for e in events if e["time"] >= cutoff]
        if not hist:
            self.mgr.log("[信息] 已连接安全日志，开始监视登录失败事件")
            return
        for e in hist:
            self.mgr.on_failed_login(e["ip"], e["time"], e["user"], e["logon_type"], e["event_id"])
        ips = len({e["ip"] for e in hist})
        self.mgr.log("[信息] 已连接安全日志，回溯最近 %d 分钟的失败事件 %d 条（%d 个来源地址）"
                     % (minutes, len(hist), ips))
        self.mgr.notify_change()


# ---------------------------------------------------------------- DoS 保护
_NETSTAT_STATES = ("ESTABLISHED", "SYN_RECEIVED", "CLOSE_WAIT", "FIN_WAIT_1", "FIN_WAIT_2")


def _split_endpoint(text: str):
    if text.startswith("["):
        idx = text.find("]")
        return text[1:idx], text[idx + 2:]
    if ":" in text:
        host, _, port = text.rpartition(":")
        return host, port
    return text, ""


def netstat_connections():
    """返回 [(本地IP, 远端IP, 状态)]"""
    rc, out = run_hidden([system_exe("netstat"), "-ano", "-p", "TCP"], timeout=25)
    rows = []
    if rc != 0:
        return rows
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() not in ("TCP", "TCPV6"):
            continue
        local, foreign, state = parts[1], parts[2], parts[3]
        if state.upper() not in _NETSTAT_STATES:
            continue
        try:
            lip, _ = _split_endpoint(local)
            fip, _ = _split_endpoint(foreign)
        except Exception:
            continue
        rows.append((lip, fip, state.upper()))
    return rows


class DosGuard(threading.Thread):
    """以单 IP 并发连接数作为 DoS 泛洪的检测依据。"""

    def __init__(self, manager):
        super().__init__(daemon=True, name="DosGuard")
        self.mgr = manager
        self.stop_event = threading.Event()

    def run(self):
        while not self.stop_event.is_set():
            cfg = self.mgr.store.cfg["dos"]
            if cfg.get("enabled"):
                self.poll(cfg)
            time.sleep(3 if cfg.get("enabled") else 15)

    def poll(self, cfg):
        rows = netstat_connections()
        if not rows:
            return
        scope_ip = self.mgr.iface_ip(cfg.get("interface") or "")
        counts = defaultdict(int)
        for lip, fip, state in rows:
            if scope_ip and lip != scope_ip:
                continue
            if not fip or fip in ("0.0.0.0", "127.0.0.1", "::", "::1"):
                continue
            if fip in self.mgr.local_ips:
                continue
            counts[fip] += 1
        threshold = max(1, int(cfg.get("threshold") or 100))
        for ip, count in counts.items():
            if count >= threshold:
                self.mgr.dos_block(ip, count, int(cfg.get("block_minutes") or 30))


# ---------------------------------------------------------------- 管理器
class Manager:
    def __init__(self, store: Store, log_cb=None, async_firewall: bool = False):
        self.store = store
        self.log_cb = log_cb or (lambda msg: None)
        self.lock = threading.RLock()
        self.fails = defaultdict(deque)
        self.local_ips = set()
        self._local_loaded = 0.0
        self._dos_alerted = {}
        self.last_check = None
        self._change_cb = None
        self.async_firewall = bool(async_firewall)
        self._firewall_lock = threading.RLock()
        self._sync_event = threading.Event()
        self._sync_cond = threading.Condition()
        self._sync_busy = False
        self._sync_thread = None
        self.watcher = SecurityWatcher(self)
        self.dos = DosGuard(self)
        self._sweeper = threading.Thread(target=self._sweep_loop, daemon=True, name="ExpirySweeper")

    # ---- 回调 ----
    def log(self, msg: str):
        try:
            self.log_cb(msg)
        except Exception:
            pass

    def set_change_callback(self, cb):
        self._change_cb = cb

    def notify_change(self):
        if self._change_cb:
            try:
                self._change_cb()
            except Exception:
                pass

    # ---- 启动 / 停止 ----
    def start(self):
        self.refresh_local_ips()
        if self.async_firewall:
            self._ensure_sync_worker()
        if not self.watcher.is_alive():
            self.watcher.start()
        if not self.dos.is_alive():
            self.dos.start()
        if not self._sweeper.is_alive():
            self._sweeper.start()

    def stop(self):
        self.watcher.stop_event.set()
        self.dos.stop_event.set()
        self.watcher.wake.set()
        self._sync_event.set()

    # ---- 本机地址 ----
    def refresh_local_ips(self):
        if time.time() - self._local_loaded < 600 and self.local_ips:
            return
        rc, out = run_hidden([
            system_exe("powershell"), "-NoProfile", "-NonInteractive", "-Command",
            "Get-NetIPAddress -AddressFamily IPv4,IPv6 -ErrorAction SilentlyContinue | "
            "ForEach-Object { $_.IPAddress }",
        ], timeout=45)
        ips = set()
        for line in out.splitlines():
            line = line.strip()
            try:
                ips.add(str(ipaddress.ip_address(line)))
            except ValueError:
                continue
        if ips:
            self.local_ips = ips
        self._local_loaded = time.time()

    def iface_ip(self, label: str) -> str:
        if not label or label.startswith("全部"):
            return ""
        m = re.search(r"\(([^)]+)\)", label)
        return m.group(1) if m else ""

    # ---- 名单 ----
    def is_allowed(self, ip: str) -> bool:
        for item in self.store.cfg["allow"]:
            if addr_contains(item.get("addr", ""), ip):
                return True
        return False

    def is_blocked(self, addr: str) -> bool:
        return self.store.find_entry("block", addr) is not None

    def entry_expiry(self, item):
        raw = item.get("expires")
        if not raw:
            return None
        try:
            return datetime.fromisoformat(raw)
        except Exception:
            return None

    def auto_expiry_minutes(self) -> int:
        """自动解封设置换算成分钟；未启用或未设置时返回 0（永久）。"""
        cfg = self.store.cfg["auto"]
        if not cfg.get("expiry", True):
            return 0
        try:
            return max(0, int(cfg.get("days") or 0)) * 1440
        except (TypeError, ValueError):
            return 0

    # ---- 封锁 ----
    def _sync_firewall(self):
        """把配置中的全部封锁地址写入两条固定规则的作用域。"""
        addrs = []
        for item in self.store.cfg["block"]:
            addr = (item or {}).get("addr")
            if addr and addr not in addrs:
                addrs.append(addr)
        with self._firewall_lock:
            return firewall_set_scope(addrs)

    def _ensure_sync_worker(self):
        if not self.async_firewall:
            return
        with self._sync_cond:
            if self._sync_thread and self._sync_thread.is_alive():
                return
            self._sync_thread = threading.Thread(
                target=self._sync_loop, daemon=True, name="FirewallSync")
            self._sync_thread.start()

    def request_sync(self):
        """非阻塞地请求同步；短时间内的多次请求会合并成一次写入。"""
        if not self.async_firewall:
            return
        self._ensure_sync_worker()
        self._sync_event.set()

    def _sync_loop(self):
        while not self.watcher.stop_event.is_set():
            if not self._sync_event.wait(1.0):
                continue
            if self.watcher.stop_event.is_set():
                break
            # 合并连续操作，避免一次批量封锁触发 N 次 PowerShell
            time.sleep(0.4)
            self._sync_event.clear()
            with self._sync_cond:
                self._sync_busy = True
            try:
                ok, msg = self._sync_firewall()
                if not ok:
                    self.log("[错误] 防火墙作用域更新失败：%s" % msg)
            except Exception as exc:                            # pragma: no cover
                self.log("[错误] 防火墙作用域更新异常：%s" % exc)
            finally:
                with self._sync_cond:
                    self._sync_busy = False
                    self._sync_cond.notify_all()

    def flush_sync(self, timeout: float = 60.0):
        """等待异步同步完成，供测试或退出前使用。"""
        if not self.async_firewall:
            return True, ""
        self.request_sync()
        deadline = time.time() + timeout
        with self._sync_cond:
            while self._sync_busy or self._sync_event.is_set():
                remaining = deadline - time.time()
                if remaining <= 0:
                    return False, "等待防火墙同步超时"
                self._sync_cond.wait(min(0.1, remaining))
        return True, ""

    def _commit_firewall_change(self):
        """名单改动后的同步策略：界面线程不等待，后台合并写入。"""
        if self.async_firewall:
            self.request_sync()
            return True, ""
        return self._sync_firewall()

    def block(self, addr: str, note: str = "", source: str = "手动", expires: datetime | None = None):
        """加入封锁名单并更新合并规则作用域，返回 (是否新增, 提示)。"""
        addr = normalize_addr(addr)
        if self.is_allowed(addr):
            return False, "该地址在允许名单中，已跳过"
        at = datetime.now()
        if self.is_blocked(addr):
            existing = self.store.find_entry("block", addr)
            if existing and not existing.get("expires") and not expires:
                return False, "该地址已在封锁名单中"
            self.store.update_entry("block", addr,
                                    expires=expires.isoformat(timespec="seconds") if expires else None)
            blocked_at = (existing or {}).get("added") or at.strftime("%Y-%m-%d %H:%M:%S")
            if expires:
                tail = "，到期时间 %s，时长 %s" % (
                    expires.strftime("%Y-%m-%d %H:%M:%S"),
                    human_duration((expires - at).total_seconds() / 60))
            else:
                tail = "，永久封锁"
            self.log("[封锁] %s（%s），封锁时间 %s%s" % (addr, source, blocked_at, tail))
            return False, "该地址已在封锁名单中"
        if not is_admin():
            return False, "需要管理员权限才能修改防火墙"
        entry = {
            "addr": addr,
            "note": note,
            "source": source,
            "added": at.strftime("%Y-%m-%d %H:%M:%S"),
            "expires": expires.isoformat(timespec="seconds") if expires else None,
        }
        self.store.add_entry("block", entry)
        ok, msg = self._commit_firewall_change()
        if not ok:
            self.store.remove_entry("block", addr)
            self.log("[错误] %s 防火墙规则更新失败：%s" % (addr, msg))
            return False, "防火墙规则更新失败：%s" % msg
        if expires:
            tail = "到期时间 %s，时长 %s" % (
                expires.strftime("%Y-%m-%d %H:%M:%S"),
                human_duration((expires - at).total_seconds() / 60))
        else:
            tail = "永久封锁"
        self.log("[封锁] %s（%s），封锁时间 %s，%s" % (
            addr, source, at.strftime("%Y-%m-%d %H:%M:%S"), tail))
        self.notify_change()
        return True, ""

    def unblock(self, addr: str, silent: bool = False):
        """从封锁名单移除并收缩合并规则作用域，返回 (成功, 提示)。"""
        addr = normalize_addr(addr)
        entry = self.store.find_entry("block", addr)
        if entry is None:
            return True, ""
        self.store.remove_entry("block", addr)
        ok, msg = self._commit_firewall_change()
        if not ok:
            self.store.add_entries("block", [entry])
            self.log("[错误] %s 防火墙规则更新失败：%s" % (addr, msg))
            return False, "防火墙规则更新失败：%s" % msg
        if not silent:
            if entry.get("added"):
                self.log("[解封] %s 已移出封锁名单（封锁时间 %s）" % (addr, entry.get("added")))
            else:
                self.log("[解封] %s 已移出封锁名单" % addr)
        self.notify_change()
        return True, ""

    def auto_block(self, ip: str, reason: str, user: str = ""):
        minutes = self.auto_expiry_minutes()
        expires = datetime.now() + timedelta(minutes=minutes) if minutes > 0 else None
        note = reason + (" · 用户 %s" % user if user else "")
        created, _ = self.block(ip, note=note, source="自动封锁", expires=expires)
        return created

    def dos_block(self, ip: str, count: int, minutes: int):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return
        last = self._dos_alerted.get(ip, 0)
        if time.time() - last < 60:
            return
        self._dos_alerted[ip] = time.time()
        expires = datetime.now() + timedelta(minutes=max(1, minutes))
        created, _ = self.block(ip, note="DoS 保护：并发连接 %d" % count, source="DoS保护", expires=expires)
        if created:
            self.log("[DoS] %s 并发连接数异常（%d），已临时封锁 %d 分钟" % (ip, count, minutes))

    # ---- 失败登录统计 ----
    def on_failed_login(self, ip, when, user="", logon_type="", event_id=None):
        try:
            ipobj = ipaddress.ip_address(ip.strip())
        except ValueError:
            return
        ip = str(ipobj)
        cfg = self.store.cfg["auto"]
        if not cfg.get("enabled"):
            return
        if ip in ("127.0.0.1", "::1"):
            return
        if self.is_allowed(ip) or self.is_blocked(ip):
            return
        self.refresh_local_ips()
        if ip in self.local_ips:
            return
        window = max(1, int(cfg.get("minutes") or 5)) * 60
        attempts = max(1, int(cfg.get("attempts") or 10))
        dq = self.fails[ip]
        dq.append(when)
        while dq and (when - dq[0]).total_seconds() > window:
            dq.popleft()
        if len(dq) >= attempts:
            dq.clear()
            self.auto_block(ip, "%d 次登录失败 / %d 分钟" % (attempts, max(1, int(cfg.get("minutes") or 5))), user)

    # ---- 到期清理 ----
    def expire_due(self):
        due = []
        for item in self.store.cfg["block"]:
            exp = self.entry_expiry(item)
            if exp and exp <= datetime.now():
                due.append(item)
        if not due:
            return False
        removed = self.store.remove_entries("block", [item["addr"] for item in due])
        ok, msg = self._commit_firewall_change()
        if not ok:
            self.store.add_entries("block", removed)
            self.log("[错误] 到期解封时防火墙规则更新失败：%s" % msg)
            return False
        for item in removed:
            exp = self.entry_expiry(item)
            self.log("[解封] %s 封锁已到期（封锁时间 %s，到期时间 %s），自动解除" % (
                item["addr"], item.get("added") or "未知",
                exp.strftime("%Y-%m-%d %H:%M:%S") if exp else "未知"))
        self.notify_change()
        return True

    def _sweep_loop(self):
        # 启动时先校准一次防火墙规则
        self.reconcile()
        while not self.watcher.stop_event.is_set():
            try:
                self.expire_due()
            except Exception as exc:                            # pragma: no cover
                self.log("[错误] 到期清理失败：%s" % exc)
            time.sleep(30)

    def reconcile(self):
        """把防火墙规则与封锁名单对齐，并把旧版按 IP 的规则合并进两条固定规则。"""
        with self.lock:
            self._reconcile()

    def _reconcile(self):
        if not is_admin():
            return
        with self._firewall_lock:
            self._reconcile_locked()

    def _reconcile_locked(self):
        detail = firewall_rules_detail()
        existing = set(detail)
        if not detail:
            existing = firewall_list_our_rules()
        if detail:
            adopted = self.adopt_legacy_rules(detail)
            if adopted:
                self.log("[信息] 从防火墙规则恢复 %d 个封锁地址：%s"
                         % (len(adopted), "、".join(adopted[:8]) + ("…" if len(adopted) > 8 else "")))
                self.notify_change()
        elif existing:
            self.log("[警告] 发现 %d 条 IPAutoBlock_ 遗留规则，但读不到远端地址，已原样保留" % len(existing))
        ok, msg = self._sync_firewall()
        if not ok:
            self.log("[错误] 合并防火墙规则失败：%s" % msg)
            return
        legacy = []
        for name in sorted(existing):
            if not is_legacy_rule_name(name):
                continue
            valid, invalid = split_remote_addresses(detail.get(name, ""))
            if not valid:
                self.log("[警告] 遗留规则 %s 的远端地址无法识别（%s），已保留未删除"
                         % (name, "、".join(invalid) or "空"))
                continue
            legacy.append(name)
        if legacy:
            ok, msg = firewall_delete_rules(legacy)
            if ok:
                self.log("[信息] 已清理 %d 条旧版单 IP 规则，保留 2 条合并规则" % len(legacy))
            else:
                self.log("[警告] 旧版单 IP 规则清理失败：%s" % msg)

    def adopt_legacy_rules(self, detail: dict):
        """防火墙里存在、但配置里没有的旧版规则，批量认领为封锁记录。"""
        if not is_admin():
            return []
        entries = []
        seen = set()
        for name in sorted(detail):
            if not is_legacy_rule_name(name):
                continue
            valid, invalid = split_remote_addresses(detail.get(name, ""))
            if invalid:
                self.log("[警告] 遗留规则 %s 的远端地址无法识别（%s），已保留未删除"
                         % (name, "、".join(invalid)))
            for addr in valid:
                if addr in seen:
                    continue
                seen.add(addr)
                if self.is_allowed(addr) or self.is_blocked(addr):
                    continue
                entries.append({
                    "addr": addr,
                    "note": "从防火墙规则恢复",
                    "source": "恢复",
                    "added": now_str("%Y-%m-%d %H:%M:%S"),
                    "expires": None,
                })
        added = self.store.add_entries("block", entries)
        return [item["addr"] for item in added]


# ---------------------------------------------------------------- 自启动
def set_autostart(enable: bool):
    task = "IPAutoBlock"
    if enable:
        exe = sys.executable
        if getattr(sys, "frozen", False):
            target = '"%s" --minimized' % exe
        else:
            target = '"%s" "%s" --minimized' % (exe, os.path.abspath(sys.argv[0]))
        rc, out = run_hidden([
            system_exe("schtasks"), "/create", "/tn", task, "/tr", target,
            "/sc", "onlogon", "/rl", "HIGHEST", "/f",
        ], timeout=45)
        return rc == 0, out
    rc, out = run_hidden([system_exe("schtasks"), "/delete", "/tn", task, "/f"], timeout=45)
    return rc == 0 or "找不到" in out or "cannot find" in out.lower(), out


def single_instance_guard():
    """返回 (mutex_handle, 是否已存在实例)。"""
    global _MUTEX_HANDLE
    try:
        handle = ctypes.windll.kernel32.CreateMutexW(None, False, MUTEX_NAME)
        _MUTEX_HANDLE = handle
        return handle, ctypes.windll.kernel32.GetLastError() == 183
    except Exception:
        return None, False


_MUTEX_HANDLE = None


def another_instance_running() -> bool:
    """检测是否已有实例持有互斥量。"""
    try:
        handle = ctypes.windll.kernel32.OpenMutexW(0x00100000, False, MUTEX_NAME)
        if handle:
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        return False
    except Exception:
        return False


def resource_path(name: str) -> str:
    """兼容 PyInstaller 单文件模式的资源路径。"""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        candidate = os.path.join(base, name)
        if os.path.exists(candidate):
            return candidate
    here = os.path.dirname(os.path.abspath(sys.argv[0]))
    candidate = os.path.join(here, name)
    if os.path.exists(candidate):
        return candidate
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
