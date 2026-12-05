"""IP 自动封锁 —— 核心逻辑

包含：配置存储、Windows 防火墙规则、安全日志（4625/4771）监视、
拒绝服务（DoS）连接检测、封锁到期清理。
全部依赖 Python 标准库，便于 PyInstaller 打包为单文件 exe。
"""
from __future__ import annotations

import copy
import ctypes
import hashlib
import html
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
from bisect import bisect_right
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

RULE_BLOCK_IN = "IPAutoBlock_Block_In"
RULE_BLOCK_OUT = "IPAutoBlock_Block_Out"
BLOCK_RULE_PREFIX = "IPAutoBlock_Block_"
LEGACY_RULE_PREFIXES = ("IPAutoBlock_In_", "IPAutoBlock_Out_")
CREATE_NO_WINDOW = 0x08000000
MUTEX_NAME = "Global\\IPAutoBlock.SingleInstance"

# 每条规则最多承载的地址数量。Windows 防火墙对单条规则的 RemoteAddress
# 没有公开的硬上限，但地址过多时写入会变慢甚至在部分版本上失败；
# 按 500 条分片后，单次写入可控，且任何一片失败都只影响该片。
SCOPE_CHUNK = 500

# 设置项取值范围：配置清洗、界面校验、保存校验三处共用同一组常量，
# 避免"配置能存、界面存不进去"或者"保存后重启被静默改值"。
LIMITS = {
    "attempts": (1, 100000),
    "minutes": (1, 10080),
    "days": (1, 3650),
    "threshold": (10, 1000000),
    "block_minutes": (1, 525600),
}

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
    """把分钟数写成便于阅读的 30 分钟 / 6 小时 / 1 天 2 小时。"""
    minutes = max(0, int(round(minutes)))
    if minutes < 60:
        return "%d 分钟" % minutes
    days, rest = divmod(minutes, 1440)
    hours, mins = divmod(rest, 60)
    if days:
        parts = ["%d 天" % days]
        if hours:
            parts.append("%d 小时" % hours)
        elif mins:
            parts.append("%d 分钟" % mins)
        return " ".join(parts)
    if hours:
        parts = ["%d 小时" % hours]
        if mins:
            parts.append("%d 分钟" % mins)
        return " ".join(parts)
    return "%d 分钟" % minutes


# ---------------------------------------------------------------- 地址处理
class AddrError(ValueError):
    pass


_LOG_FILE_LOCK = threading.Lock()


def append_file_log(path: Path, line: str, max_bytes: int = 5 * 1024 * 1024,
                    backups: int = 5):
    """追加日志并按大小轮转，避免长时间运行占满磁盘。"""
    with _LOG_FILE_LOCK:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = (line.rstrip("\n") + "\n").encode("utf-8")
        if path.exists() and path.stat().st_size + len(payload) > max_bytes:
            oldest = path.with_name(path.name + ".%d" % backups)
            try:
                oldest.unlink()
            except OSError:
                pass
            for index in range(backups - 1, 0, -1):
                source = path.with_name(path.name + ".%d" % index)
                target = path.with_name(path.name + ".%d" % (index + 1))
                if source.exists():
                    try:
                        os.replace(source, target)
                    except OSError:
                        pass
            try:
                os.replace(path, path.with_name(path.name + ".1"))
            except OSError:
                pass
        with open(path, "ab") as fh:
            fh.write(payload)
            fh.flush()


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


def _addr_bounds(addr: str) -> tuple[int, int, int] | None:
    """把单个 IP、网段或范围统一为 (版本, 起始整数, 结束整数)。"""
    try:
        addr = normalize_addr(addr)
        if not addr:
            return None
        if "-" in addr:
            first, last = (ipaddress.ip_address(x) for x in addr.split("-", 1))
            if first.version != last.version:
                return None
            return first.version, min(int(first), int(last)), max(int(first), int(last))
        if "/" in addr:
            network = ipaddress.ip_network(addr, strict=False)
            return network.version, int(network[0]), int(network[-1])
        address = ipaddress.ip_address(addr)
        return address.version, int(address), int(address)
    except Exception:
        return None


def addr_contains(entry: str, ip: str) -> bool:
    """判断单个 IP 是否被某个 IP/网段/范围条目覆盖。"""
    outer, inner = _addr_bounds(entry), _addr_bounds(ip)
    if not outer or not inner or outer[0] != inner[0] or inner[1] != inner[2]:
        return False
    return outer[1] <= inner[1] <= outer[2]


def addr_overlap(first: str, second: str) -> bool:
    """判断两个 IP/网段/范围是否有交集，IPv4 与 IPv6 不会互相误配。"""
    left, right = _addr_bounds(first), _addr_bounds(second)
    if not left or not right or left[0] != right[0]:
        return False
    return left[1] <= right[2] and right[1] <= left[2]


def is_full_range(addr: str) -> bool:
    """判断条目是否覆盖整个地址空间（0.0.0.0/0 或 ::/0）。"""
    bounds = _addr_bounds(addr)
    if not bounds:
        return False
    version, start, end = bounds
    return start == 0 and end == (2 ** (32 if version == 4 else 128) - 1)


def addr_hits_any(addr: str, candidates) -> str:
    """返回 candidates 中第一个与 addr 有交集的地址；没有交集时返回空字符串。"""
    for item in candidates or ():
        if item and addr_overlap(addr, item):
            return str(item)
    return ""


# ---------------------------------------------------------------- 配置存储
def _merge(base, patch):
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def _bool_value(value, default=False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("1", "true", "yes", "on", "是", "启用"):
            return True
        if lowered in ("0", "false", "no", "off", "否", "禁用"):
            return False
    return default


def _int_value(value, default, minimum, maximum) -> int:
    try:
        return max(minimum, min(maximum, int(str(value).strip())))
    except (TypeError, ValueError):
        return default


def _sanitize_entries(value, kind, warnings=None) -> list[dict]:
    result, seen = [], set()
    if not isinstance(value, list):
        return result
    for item in value:
        if not isinstance(item, dict):
            continue
        try:
            addr = normalize_addr(str(item.get("addr", "")))
        except (AddrError, TypeError, ValueError):
            continue
        if not addr or addr in seen:
            continue
        seen.add(addr)
        entry = {"addr": addr, "note": str(item.get("note", "") or "")}
        added = item.get("added")
        entry["added"] = added if isinstance(added, str) and added else now_str()
        if kind == "block":
            expires = item.get("expires")
            if isinstance(expires, str) and expires.strip():
                try:
                    datetime.fromisoformat(expires.replace("Z", "+00:00"))
                except ValueError:
                    expires = None
                    if warnings is not None:
                        warnings.append("%s 的到期时间无法解析，已按永久封锁保留" % addr)
            else:
                expires = None
            entry["expires"] = expires
            entry["source"] = str(item.get("source", "手动") or "手动")
        result.append(entry)
    return result


def _sanitize_config(raw, warnings=None) -> dict:
    """只接受预期字段和类型，单个坏条目不会拖垮整个程序。"""
    base = copy.deepcopy(DEFAULT_CONFIG)
    if not isinstance(raw, dict):
        return base
    auto = raw.get("auto") if isinstance(raw.get("auto"), dict) else {}
    dos = raw.get("dos") if isinstance(raw.get("dos"), dict) else {}
    base["auto"] = {
        "enabled": _bool_value(auto.get("enabled"), True),
        "attempts": _int_value(auto.get("attempts"), 10, *LIMITS["attempts"]),
        "minutes": _int_value(auto.get("minutes"), 5, *LIMITS["minutes"]),
        "expiry": _bool_value(auto.get("expiry"), True),
        "days": _int_value(auto.get("days"), 1, *LIMITS["days"]),
    }
    base["dos"] = {
        "enabled": _bool_value(dos.get("enabled"), False),
        "interface": str(dos.get("interface", "") or ""),
        "threshold": _int_value(dos.get("threshold"), 100, *LIMITS["threshold"]),
        "block_minutes": _int_value(dos.get("block_minutes"), 30, *LIMITS["block_minutes"]),
    }
    base["allow"] = _sanitize_entries(raw.get("allow"), "allow", warnings)
    base["block"] = _sanitize_entries(raw.get("block"), "block", warnings)
    base["autostart"] = _bool_value(raw.get("autostart"), False)
    return base


class Store:
    def __init__(self):
        self.lock = threading.RLock()
        self.path = CONFIG_FILE
        self.backup_path = CONFIG_FILE.with_name("config.json.bak")
        self.load_note = ""
        self.version = 0            # 数据变更代数，供名单索引缓存做失效判断
        self._last_text = None      # 上一次成功加载/保存的 JSON 文本
        self.snapshot_backup()
        self.data = self._load()
        self.version += 1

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
                text = candidate.read_text(encoding="utf-8")
                raw = json.loads(text)
                if not isinstance(raw, dict):
                    continue
                # 兼容只有 expiry_minutes 的旧配置。
                raw = copy.deepcopy(raw)
                raw_auto = raw.get("auto") if isinstance(raw.get("auto"), dict) else {}
                if "days" not in raw_auto and "expiry_minutes" in raw_auto:
                    mins = _int_value(raw_auto.get("expiry_minutes"), 1440, 1, 5256000)
                    raw_auto["days"] = max(1, (mins + 1439) // 1440)
                    raw["auto"] = raw_auto
                self._last_text = text
                if candidate != self.path:
                    self.load_note = "主配置无法读取，已从 config.json.bak 恢复"
                warnings = []
                data = _sanitize_config(raw, warnings)
                if warnings:
                    note = "；".join(warnings[:3]) + ("…" if len(warnings) > 3 else "")
                    self.load_note = (self.load_note + "；" if self.load_note else "") + note
                return data
            except Exception:
                continue
        self.load_note = "配置无法读取，已使用默认设置"
        return copy.deepcopy(DEFAULT_CONFIG)

    @property
    def cfg(self):
        with self.lock:
            return copy.deepcopy(self.data)

    def section(self, name: str):
        with self.lock:
            return copy.deepcopy(self.data.get(name, {}))

    def entries(self, kind: str):
        with self.lock:
            return copy.deepcopy(self.data.get(kind, []))

    def scopes(self, kind: str):
        with self.lock:
            return tuple(x.get("addr", "") for x in self.data.get(kind, []))

    def count(self, kind: str) -> int:
        with self.lock:
            return len(self.data.get(kind, []))

    def save(self):
        with self.lock:
            text = json.dumps(self.data, ensure_ascii=False, indent=2)
            # .bak 直接用上一次有效的内存快照，避免每次保存都回读并解析整份旧文件。
            if self._last_text is not None and self.path.exists():
                try:
                    self.backup_path.write_text(self._last_text, encoding="utf-8")
                except OSError:
                    pass
            tmp = self.path.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            self._last_text = text
            self.version += 1

    def reload(self):
        with self.lock:
            self.data = self._load()
            self.version += 1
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
            seen = {x.get("addr") for x in self.data[kind]}
            for entry in entries:
                addr = entry.get("addr")
                if not addr or addr in seen:
                    continue
                seen.add(addr)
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
    """把 PowerShell 写入私有临时目录再执行，避免地址多时命令行超长。

    临时脚本放在程序自己的 run 目录（而不是系统 TEMP），并尽量缩短
    "写入 → 执行 → 删除" 的窗口；脚本内容全部来自本模块生成，
    地址经过 normalize_addr、字符串经过单引号转义，不存在注入面。
    """
    path = None
    run_dir = app_dir() / "run"
    try:
        run_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False,
                                         encoding="utf-8-sig", dir=str(run_dir)) as fh:
            fh.write(script)
            path = fh.name
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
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


def _chunk_rule_pairs(count: int):
    """返回 count 组 (入站规则名, 出站规则名)；第 1 组沿用旧名字，便于平滑升级。"""
    pairs = []
    for index in range(1, count + 1):
        if index == 1:
            pairs.append((RULE_BLOCK_IN, RULE_BLOCK_OUT))
        else:
            pairs.append(("%s_%d" % (RULE_BLOCK_IN, index),
                          "%s_%d" % (RULE_BLOCK_OUT, index)))
    return pairs


def firewall_remove_block_rules():
    """删除全部封锁规则（含分片）；用于封锁名单为空时清空作用域。"""
    script = _firewall_script([
        "$existing = @(Get-NetFirewallRule -DisplayName 'IPAutoBlock_Block_*' "
        "-ErrorAction SilentlyContinue)",
        "if ($existing.Count -gt 0) { $existing | Remove-NetFirewallRule -ErrorAction Stop }",
        "$left = @(Get-NetFirewallRule -DisplayName 'IPAutoBlock_Block_*' "
        "-ErrorAction SilentlyContinue)",
        "if ($left.Count -ne 0) { throw 'firewall rules still exist after removal' }",
    ])
    return _run_ps_script(script, timeout=90)


def firewall_set_scope(addrs):
    """把封锁名单写进分片规则的作用域。

    Windows 防火墙一条规则只能覆盖一个方向，因此每个分片是"入站 + 出站"一对；
    每片最多 SCOPE_CHUNK 个地址，第 1 片沿用旧规则名，升级时不需要额外迁移。
    名单变短时，多余的分片规则会在同一次脚本里删除。
    """
    addrs = list(dict.fromkeys(str(a) for a in (addrs or []) if a))
    if not addrs:
        return firewall_remove_block_rules()
    chunks = [addrs[i:i + SCOPE_CHUNK] for i in range(0, len(addrs), SCOPE_CHUNK)]
    pairs = _chunk_rule_pairs(len(chunks))
    desired = [name for pair in pairs for name in pair]
    lines = [
        "$desired = @(%s)" % ", ".join(_ps_literal(n) for n in desired),
        "$stale = @(Get-NetFirewallRule -DisplayName 'IPAutoBlock_Block_*' "
        "-ErrorAction SilentlyContinue | "
        "Where-Object { $desired -notcontains $_.DisplayName })",
        "if ($stale.Count -gt 0) { $stale | Remove-NetFirewallRule -ErrorAction Stop }",
    ]
    for index, chunk in enumerate(chunks, 1):
        var = "$ips%d" % index
        lines.append("%s = @(" % var)
        lines.append(",\n".join("    " + _ps_literal(a) for a in chunk))
        lines.append(")")
        in_name, out_name = pairs[index - 1]
        lines.append("$pair%d = @(%s, %s)" % (index, _ps_literal(in_name), _ps_literal(out_name)))
        lines.append("$specs%d = @(@{ Name = %s; Direction = 'Inbound' }, "
                     "@{ Name = %s; Direction = 'Outbound' })"
                     % (index, _ps_literal(in_name), _ps_literal(out_name)))
        lines.append("$existing%d = @(Get-NetFirewallRule -Name $pair%d "
                     "-ErrorAction SilentlyContinue)" % (index, index))
        lines.append("if ($existing%d.Count -eq 2) {" % index)
        lines.append("  Set-NetFirewallRule -Name $pair%d -Enabled True -Action Block "
                     "-Profile Any -RemoteAddress %s" % (index, var))
        lines.append("} else {")
        lines.append("  foreach ($spec in $specs%d) {" % index)
        lines.append("    $rule = Get-NetFirewallRule -Name $spec.Name "
                     "-ErrorAction SilentlyContinue | Select-Object -First 1")
        lines.append("    if ($rule) {")
        lines.append("      Set-NetFirewallRule -Name $rule.Name -Enabled True "
                     "-Direction $spec.Direction -Action Block -Profile Any "
                     "-RemoteAddress %s" % var)
        lines.append("    } else {")
        lines.append("      New-NetFirewallRule -Name $spec.Name -DisplayName $spec.Name "
                     "-Direction $spec.Direction -Action Block -Enabled True -Profile Any "
                     "-RemoteAddress %s | Out-Null" % var)
        lines.append("    }")
        lines.append("  }")
        lines.append("}")
        lines.append("$verify%d = @(Get-NetFirewallRule -Name $pair%d -ErrorAction Stop)" % (index, index))
        lines.append("if ($verify%d.Count -ne 2) { throw 'firewall verify failed: chunk %d' }"
                     % (index, index))
    timeout = 240 if len(addrs) <= 4000 else 420
    return _run_ps_script(_firewall_script(lines), timeout=timeout)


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
    """返回 {规则名: 远端地址}，只枚举本工具自己的规则。

    以前用 `netsh show rule name=all` 再解析中英文标签，规则多时慢，
    而且依赖标签语言和换行；现在只取 IPAutoBlock_* 的规则和地址过滤器，
    输出用制表符分隔，不受系统语言影响。
    """
    rc, out = run_hidden([
        system_exe("powershell"), "-NoProfile", "-NonInteractive", "-Command",
        "Get-NetFirewallRule -DisplayName 'IPAutoBlock_*' -ErrorAction SilentlyContinue | "
        "ForEach-Object { $filter = $_ | Get-NetFirewallAddressFilter "
        "-ErrorAction SilentlyContinue; "
        "$addr = if ($filter) { ($filter.RemoteAddress -join ';') } else { '' }; "
        "\"$($_.DisplayName)`t$addr\" }",
    ], timeout=90)
    detail = {}
    if rc != 0:
        return detail
    for line in out.splitlines():
        line = line.strip()
        if not line or "\t" not in line:
            continue
        name, value = line.split("\t", 1)
        name = name.strip()
        if name.startswith("IPAutoBlock_"):
            detail[name] = value.strip()
    return detail


def firewall_read_scope():
    """读取当前封锁规则实际生效的地址集合，用于和配置比对是否漂移。"""
    detail = firewall_rules_detail()
    addrs = set()
    for name, value in detail.items():
        if not name.startswith(BLOCK_RULE_PREFIX):
            continue
        valid, _invalid = split_remote_addresses(value)
        addrs.update(valid)
    return addrs


def split_remote_addresses(value):
    """拆分地址列表（支持 ; 和 , 分隔），规范 /32、/128 并返回 (有效, 无效)。"""
    valid = []
    invalid = []
    for part in re.split(r"[;,]", str(value or "")):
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
        data = {key: html.unescape(value) for key, value in _DATA_RE.findall(blob)}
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


def failures_xpath(minutes: int = 0, after_record_id=None) -> str:
    """构造登录失败事件 XPath，支持按 EventRecordID 增量续读。"""
    cond = "EventID=4625 or EventID=4771"
    if after_record_id is not None:
        cond = "(%s) and EventRecordID > %d" % (cond, int(after_record_id))
    elif minutes and minutes > 0:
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
        self._last_baseline_check = 0.0

    def run(self):
        while not self.stop_event.is_set():
            try:
                cfg = self.mgr.store.section("auto")
                if cfg.get("enabled"):
                    self.poll()
                    wait = 6
                else:
                    wait = 20
            except Exception as exc:
                self.mgr.last_error = str(exc)
                now = time.time()
                if now - self._last_warn > 300:
                    self._last_warn = now
                    self.mgr.log("[错误] 安全日志监视异常，将继续重试：%s" % exc)
                wait = 10
            self.wake.wait(wait)
            self.wake.clear()

    def poll(self):
        cfg = self.mgr.store.section("auto")
        minutes = max(10, _int_value(cfg.get("minutes"), 5, 1, 10080) * 2)
        now = time.time()
        incremental = self.last_record_id is not None and now - self._last_baseline_check < 60
        if incremental:
            # 正序按记录号分批续读；即使一次超过 5000 条，下一轮也能从断点继续。
            xpath = failures_xpath(after_record_id=self.last_record_id)
            direction, limit = "/rd:false", 5000
        else:
            self._last_baseline_check = now
            xpath = failures_xpath(minutes)
            direction, limit = "/rd:true", 2000
        rc, out = run_hidden([
            system_exe("wevtutil"), "qe", "Security",
            "/q:" + xpath,
            direction, "/f:xml", "/c:%d" % limit,
        ], timeout=45)
        self.mgr.last_check = datetime.now()
        if rc != 0:
            self.mgr.last_error = out.splitlines()[0] if out else "wevtutil 返回错误码 %s" % rc
            if now - self._last_warn > 300:
                self._last_warn = now
                self.mgr.log("[警告] 读取安全日志失败（需以管理员身份运行）：%s" % self.mgr.last_error)
            return
        self.mgr.last_success = datetime.now()
        self.mgr.last_error = ""
        events = parse_security_events(out)
        if not events:
            if self.last_record_id is None:
                self.last_record_id = 0
                self.mgr.log("[信息] 已连接安全日志，最近 %d 分钟内没有登录失败记录" % minutes)
            return
        if self.last_record_id is None:
            self.last_record_id = events[-1]["record_id"]
            if len(events) >= 2000:
                self.mgr.log("[警告] 启动回溯达到 2000 条上限，更早的历史事件未纳入本次统计")
            self.backfill(events, minutes)
            return
        if events[-1]["record_id"] < self.last_record_id:
            # 日志被清空/轮转：重置基线后继续处理本批事件，避免"清一次日志"
            # 就把刚刚发生的失败记录整段丢掉。
            self.last_record_id = 0
            self.mgr.log("[信息] 安全日志已清空或轮转，已重建基线并继续统计当前窗口内事件")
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
    """返回 [(本地IP, 远端IP, 状态)]；同时包含 IPv4 与 IPv6。"""
    # 不带 -p TCP：带 -p 时 netstat 只列出 IPv4 的 TCP，会漏掉 IPv6 连接。
    rc, out = run_hidden([system_exe("netstat"), "-ano"], timeout=25)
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
            try:
                cfg = self.mgr.store.section("dos")
                if cfg.get("enabled"):
                    self.poll(cfg)
                    self.mgr.dos_error = ""
                wait = 3 if cfg.get("enabled") else 15
            except Exception as exc:
                self.mgr.dos_error = str(exc)
                now = time.time()
                if now - getattr(self, "_last_warn", 0) > 300:
                    self._last_warn = now
                    self.mgr.log("[错误] DoS 监视异常，将继续重试：%s" % exc)
                wait = 10
            self.stop_event.wait(wait)

    def poll(self, cfg):
        # 本机地址会变化（DHCP / 新 VPN / 网卡切换），DoS 轮询里也刷新一次；
        # refresh_local_ips 自己做了 600 秒节流，不会每 3 秒起一个 PowerShell。
        self.mgr.refresh_local_ips()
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
        self._state_lock = threading.RLock()
        self.local_ips = set()
        self._local_loaded = 0.0
        self._local_lock = threading.Lock()
        self._dos_alerted = {}
        self.last_check = None
        self.last_success = None
        self.last_error = ""
        self.dos_error = ""
        self._change_cb = None
        self.async_firewall = bool(async_firewall)
        self._firewall_lock = threading.RLock()
        self._sync_event = threading.Event()
        self._sync_cond = threading.Condition()
        self._sync_busy = False
        self._sync_thread = None
        self._sync_generation = 0
        self._sync_completed = 0
        self._sync_last_error = ""
        self._sync_last_success = None
        self._sync_attempt_generation = -1
        self._sync_attempts = 0
        self._retry_timer = None
        self._applied_scope_hash = ""
        self._last_reconcile = 0.0
        # 名单索引缓存：按 Store.version 失效，把每次失败登录的 O(n) 扫描降到 O(1)。
        self._index_lock = threading.Lock()
        self._index_version = -1
        self._index = {}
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
        # 网卡枚举可能启动 PowerShell，不能阻塞 Qt 主线程。
        threading.Thread(target=self.refresh_local_ips, daemon=True,
                         name="LocalAddressRefresh").start()
        if self.async_firewall:
            self._ensure_sync_worker()
        if not self.watcher.is_alive():
            self.watcher.start()
        if not self.dos.is_alive():
            self.dos.start()
        if not self._sweeper.is_alive():
            self._sweeper.start()

    def stop(self, flush_timeout: float = 10.0):
        if self.async_firewall and self._sync_generation > self._sync_completed:
            ok, msg = self.flush_sync(timeout=flush_timeout)
            if not ok:
                self.log("[警告] 退出前防火墙同步未完全结束：%s" % msg)
        self.watcher.stop_event.set()
        self.dos.stop_event.set()
        self.watcher.wake.set()
        with self._sync_cond:
            if self._retry_timer:
                self._retry_timer.cancel()
            self._sync_event.set()
            self._sync_cond.notify_all()

    # ---- 本机地址 ----
    def refresh_local_ips(self):
        if time.time() - self._local_loaded < 600:
            return
        with self._local_lock:
            if time.time() - self._local_loaded < 600:
                return
            rc, out = run_hidden([
                system_exe("powershell"), "-NoProfile", "-NonInteractive", "-Command",
                "Get-NetIPAddress -AddressFamily IPv4,IPv6 -ErrorAction SilentlyContinue | "
                "ForEach-Object { $_.IPAddress }",
            ], timeout=45)
            ips = set()
            if rc == 0:
                for line in out.splitlines():
                    try:
                        ips.add(str(ipaddress.ip_address(line.strip())))
                    except ValueError:
                        continue
            if ips:
                self.local_ips = ips
            # 失败也做短时间退避，避免每个登录失败事件都启动一次 PowerShell。
            self._local_loaded = time.time()

    def iface_ip(self, label: str) -> str:
        if not label or label.startswith("全部"):
            return ""
        m = re.search(r"\(([^)]+)\)", label)
        return m.group(1) if m else ""

    # ---- 名单 ----
    def _scope_index(self, kind: str):
        """返回名单索引：(精确地址集合, {版本: 合并后的区间列表})。

        网段/范围先按版本合并成互不重叠、按起点排序的区间，查询时二分，
        否则 4000 条纯网段名单每判定一次都要扫全表（实测约 17 ms）。
        数据没变时直接复用上次构建的结果。
        """
        version = self.store.version
        with self._index_lock:
            if self._index_version != version:
                self._index = {}
                self._index_version = version
            cached = self._index.get(kind)
            if cached is not None:
                return cached
            exact, spans = set(), {4: [], 6: []}
            for scope in self.store.scopes(kind):
                bounds = _addr_bounds(scope) if scope else None
                if not bounds:
                    continue
                ver, first, last = bounds
                if first == last:
                    exact.add(str(ipaddress.ip_address(first)))
                else:
                    spans[ver].append((first, last))
            intervals = {}
            for ver, items in spans.items():
                if not items:
                    continue
                items.sort()
                merged = [list(items[0])]
                for first, last in items[1:]:
                    if first <= merged[-1][1] + 1:
                        merged[-1][1] = max(merged[-1][1], last)
                    else:
                        merged.append([first, last])
                intervals[ver] = [tuple(x) for x in merged]
            cached = (frozenset(exact), intervals)
            self._index[kind] = cached
            return cached

    @staticmethod
    def _scope_hit(index, addr: str) -> bool:
        exact, intervals = index
        if not exact and not intervals:
            return False
        bounds = _addr_bounds(addr)
        if not bounds:
            return False
        ver, first, last = bounds
        spans = intervals.get(ver) or []
        if first == last:
            canonical = str(ipaddress.ip_address(first))
            if canonical in exact:
                return True
            pos = bisect_right(spans, (first, float("inf")))
            return pos > 0 and spans[pos - 1][0] <= first <= spans[pos - 1][1]
        # 范围查询不常见，精确地址逐个比整数即可；区间查最近的一个起点。
        for item in exact:
            try:
                value = int(ipaddress.ip_address(item))
            except ValueError:
                continue
            if first <= value <= last:
                return True
        pos = bisect_right(spans, (last, float("inf")))
        return pos > 0 and spans[pos - 1][1] >= first

    def is_allowed(self, addr: str) -> bool:
        return self._scope_hit(self._scope_index("allow"), addr)

    def is_blocked(self, addr: str) -> bool:
        return self._scope_hit(self._scope_index("block"), addr)

    def entry_expiry(self, item):
        raw = item.get("expires")
        if not raw:
            return None
        try:
            value = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            if value.tzinfo is not None:
                value = value.astimezone().replace(tzinfo=None)
            return value
        except Exception:
            return None

    def auto_expiry_minutes(self) -> int:
        """自动解封设置换算成分钟；未启用时返回 0（永久）。"""
        cfg = self.store.section("auto")
        if not cfg.get("expiry", True):
            return 0
        return _int_value(cfg.get("days"), 1, 1, 3650) * 1440

    # ---- 封锁 ----
    def _sync_firewall(self, force: bool = False):
        """把配置中的全部封锁地址写入分片规则的作用域。"""
        addrs = list(dict.fromkeys(a for a in self.store.scopes("block") if a))
        digest = hashlib.sha256("\n".join(addrs).encode("utf-8")).hexdigest()
        with self._firewall_lock:
            if not force and digest == self._applied_scope_hash:
                return True, ""
            ok, msg = firewall_set_scope(addrs)
            if ok:
                self._applied_scope_hash = digest
            return ok, msg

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
        """非阻塞地请求同步；每次配置变更都有明确的代数，避免等待竞态。"""
        if not self.async_firewall:
            return
        self._ensure_sync_worker()
        with self._sync_cond:
            self._sync_generation += 1
            self._sync_event.set()
            self._sync_cond.notify_all()

    def _wake_for_retry(self):
        with self._sync_cond:
            self._retry_timer = None
            if not self.watcher.stop_event.is_set():
                self._sync_event.set()
                self._sync_cond.notify_all()

    def _sync_loop(self):
        while not self.watcher.stop_event.is_set():
            if not self._sync_event.wait(1.0):
                continue
            if self.watcher.stop_event.is_set() or self.watcher.stop_event.wait(0.25):
                break
            with self._sync_cond:
                generation = self._sync_generation
                if generation == self._sync_completed:
                    self._sync_event.clear()
                    continue
                if self._sync_attempt_generation != generation:
                    self._sync_attempt_generation = generation
                    self._sync_attempts = 0
                self._sync_attempts += 1
                attempts = self._sync_attempts
                self._sync_busy = True
                self._sync_event.clear()
            try:
                ok, msg = self._sync_firewall()
            except Exception as exc:                            # pragma: no cover
                ok, msg = False, str(exc)
            with self._sync_cond:
                if ok:
                    self._sync_completed = generation
                    self._sync_last_error = ""
                    self._sync_last_success = datetime.now()
                    self._sync_attempts = 0
                else:
                    self._sync_last_error = msg or "未知错误"
                self._sync_busy = False
                self._sync_cond.notify_all()
                should_retry = (not ok and attempts < 3 and
                                generation == self._sync_generation and
                                not self.watcher.stop_event.is_set())
                if should_retry:
                    timer = threading.Timer(2 ** attempts, self._wake_for_retry)
                    timer.daemon = True
                    self._retry_timer = timer
                    timer.start()
            if ok:
                self.log("[信息] 防火墙规则已同步生效")
            else:
                self.log("[错误] 防火墙作用域更新失败%s：%s" % (
                    "，将自动重试" if should_retry else "，请检查权限或稍后重新校准", msg))
            self.notify_change()

    def sync_status(self) -> dict:
        with self._sync_cond:
            pending = self._sync_generation > self._sync_completed or self._sync_busy
            failed = bool(self._sync_last_error) and self._sync_generation > self._sync_completed
            return {
                "pending": pending,
                "failed": failed,
                "error": self._sync_last_error,
                "last_success": self._sync_last_success,
            }

    def flush_sync(self, timeout: float = 60.0):
        """等待调用前已经产生的变更真正完成，不再额外制造一次无效同步。"""
        if not self.async_firewall:
            return True, ""
        self._ensure_sync_worker()
        with self._sync_cond:
            target = self._sync_generation
        deadline = time.time() + timeout
        with self._sync_cond:
            while self._sync_completed < target or self._sync_busy:
                remaining = deadline - time.time()
                if remaining <= 0:
                    return False, self._sync_last_error or "等待防火墙同步超时"
                self._sync_cond.wait(min(0.1, remaining))
            return True, ""

    def _commit_firewall_change(self):
        """名单改动后的同步策略：界面线程不等待，后台合并写入。

        注意：异步模式下返回 True 只表示"已入队"，不代表规则已经写进防火墙；
        真正的结果通过 sync_status()/日志暴露，失败会自动重试并在下次
        5 分钟校准时重新对齐。回滚逻辑只对同步模式生效。
        """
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
        existing = self.store.find_entry("block", addr)
        if existing:
            if not existing.get("expires") and not expires:
                return False, "该地址已在封锁名单中"
            self.store.update_entry("block", addr,
                                    expires=expires.isoformat(timespec="seconds") if expires else None)
            blocked_at = existing.get("added") or at.strftime("%Y-%m-%d %H:%M:%S")
            if expires:
                tail = "，到期时间 %s，时长 %s" % (
                    expires.strftime("%Y-%m-%d %H:%M:%S"),
                    human_duration((expires - at).total_seconds() / 60))
            else:
                tail = "，永久封锁"
            self.log("[封锁] %s（%s），封锁时间 %s%s" % (addr, source, blocked_at, tail))
            self.notify_change()
            return False, "该地址已在封锁名单中"
        if self.is_blocked(addr):
            return False, "该地址已被现有封锁网段或范围覆盖"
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

    def block_many(self, entries):
        """批量新增封锁：一次校验、一次保存、一次同步、一次界面通知。"""
        if not is_admin():
            return [], [(str((x or {}).get("addr", "")), "需要管理员权限才能修改防火墙")
                        for x in entries]
        cfg = self.store.cfg
        allow_scopes = [x.get("addr", "") for x in cfg["allow"]]
        block_scopes = [x.get("addr", "") for x in cfg["block"]]
        # 普通单 IP 使用哈希索引，避免批量导入时形成 O(n²) 的地址解析循环。
        exact_blocks, ranged_blocks = set(), []
        for scope in block_scopes:
            if "/" not in scope and "-" not in scope:
                exact_blocks.add(str(ipaddress.ip_address(scope)))
            else:
                ranged_blocks.append(scope)
        accepted, skipped = [], []
        now = datetime.now()
        for raw in entries:
            try:
                addr = normalize_addr(str(raw.get("addr", "")))
            except (AddrError, AttributeError) as exc:
                skipped.append((str((raw or {}).get("addr", "")), str(exc)))
                continue
            if any(addr_overlap(scope, addr) for scope in allow_scopes):
                skipped.append((addr, "该地址与允许名单重叠，已跳过"))
                continue
            is_exact = "/" not in addr and "-" not in addr
            exact_key = str(ipaddress.ip_address(addr)) if is_exact else None
            if is_exact:
                covered = exact_key in exact_blocks or any(
                    addr_overlap(scope, addr) for scope in ranged_blocks)
            else:
                # 网段/范围数量通常很少；只有这类条目需要与全部现有地址比对。
                covered = any(addr_overlap(scope, addr) for scope in block_scopes)
            if covered:
                skipped.append((addr, "该地址已被现有封锁条目覆盖"))
                continue
            expires = raw.get("expires")
            if isinstance(expires, datetime):
                expires = expires.isoformat(timespec="seconds")
            entry = {
                "addr": addr,
                "note": str(raw.get("note", "") or ""),
                "source": str(raw.get("source", "手动") or "手动"),
                "added": str(raw.get("added") or now.strftime("%Y-%m-%d %H:%M:%S")),
                "expires": expires or None,
            }
            accepted.append(entry)
            block_scopes.append(addr)
            if is_exact:
                exact_blocks.add(exact_key)
            else:
                ranged_blocks.append(addr)
        added = self.store.add_entries("block", accepted)
        if not added:
            return [], skipped
        ok, msg = self._commit_firewall_change()
        if not ok:
            self.store.remove_entries("block", [x["addr"] for x in added])
            return [], skipped + [(x["addr"], "防火墙规则更新失败：%s" % msg) for x in added]
        for entry in added:
            expires = self.entry_expiry(entry)
            tail = ("到期时间 %s" % expires.strftime("%Y-%m-%d %H:%M:%S")) if expires else "永久封锁"
            self.log("[封锁] %s（%s），封锁时间 %s，%s" % (
                entry["addr"], entry["source"], entry["added"], tail))
        self.notify_change()
        return added, skipped

    def unblock(self, addr: str, silent: bool = False, notify: bool = True):
        """从封锁名单移除并收缩合并规则作用域，返回 (成功, 提示)。"""
        addr = normalize_addr(addr)
        entry = self.store.find_entry("block", addr)
        if entry is None:
            return True, ""
        if not is_admin():
            return False, "需要管理员权限才能修改防火墙"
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
        if notify:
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
        with self._state_lock:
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
        cfg = self.store.section("auto")
        if not cfg.get("enabled"):
            return
        if ip in ("127.0.0.1", "::1"):
            return
        if self.is_allowed(ip) or self.is_blocked(ip):
            return
        self.refresh_local_ips()
        if ip in self.local_ips:
            return
        window_minutes = _int_value(cfg.get("minutes"), 5, 1, 10080)
        window = window_minutes * 60
        attempts = _int_value(cfg.get("attempts"), 10, 1, 100000)
        with self._state_lock:
            dq = self.fails[ip]
            dq.append(when)
            while dq and (when - dq[0]).total_seconds() > window:
                dq.popleft()
            reached = len(dq) >= attempts
            if reached:
                dq.clear()
        if reached:
            self.auto_block(ip, "%d 次登录失败 / %d 分钟" % (attempts, window_minutes), user)

    def _prune_state(self):
        """清理长期运行积累的失败队列和 DoS 提示状态。"""
        now = time.time()
        with self._state_lock:
            for ip in list(self.fails):
                dq = self.fails[ip]
                while dq:
                    try:
                        age = now - dq[0].timestamp()
                    except (AttributeError, TypeError, ValueError):
                        age = 7200
                    if age <= 3600:
                        break
                    dq.popleft()
                if not dq:
                    self.fails.pop(ip, None)
            for ip, alerted in list(self._dos_alerted.items()):
                if now - alerted > 3600:
                    self._dos_alerted.pop(ip, None)

    # ---- 到期清理 ----
    def expire_due(self):
        due = []
        for item in self.store.entries("block"):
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
        try:
            self.reconcile()
        except Exception as exc:
            self.log("[错误] 启动防火墙校准失败，将稍后重试：%s" % exc)
        self._last_reconcile = time.time()
        while not self.watcher.stop_event.is_set():
            try:
                self.expire_due()
                self._prune_state()
                if time.time() - self._last_reconcile >= 300:
                    # 每 5 分钟核对一次实际规则是否与配置一致，只有漂移时才重写；
                    # 避免无谓地反复写几万个地址。
                    current = firewall_read_scope()
                    wanted = {a for a in self.store.scopes("block") if a}
                    if current != wanted:
                        self.log("[信息] 检测到防火墙规则与名单不一致，正在重新校准")
                        ok, msg = self._sync_firewall(force=True)
                        if not ok:
                            self.log("[警告] 定期防火墙校准失败：%s" % msg)
                    self._last_reconcile = time.time()
            except Exception as exc:                            # pragma: no cover
                self.log("[错误] 后台维护任务失败：%s" % exc)
            self.watcher.stop_event.wait(30)

    def reconcile(self):
        """把防火墙规则与封锁名单对齐，并把旧版按 IP 的规则并入分片规则。"""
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
        ok, msg = self._sync_firewall(force=True)
        if not ok:
            self.log("[错误] 防火墙规则校准失败：%s" % msg)
            return
        legacy = []
        for name in sorted(existing):
            if not is_legacy_rule_name(name):
                continue
            valid, invalid = split_remote_addresses(detail.get(name, ""))
            if not valid or invalid:
                self.log("[警告] 遗留规则 %s 含无法识别的远端地址（%s），已保留未删除"
                         % (name, "、".join(invalid) or "空"))
                continue
            legacy.append(name)
        if legacy:
            ok, msg = firewall_delete_rules(legacy)
            if ok:
                self.log("[信息] 已清理 %d 条旧版单 IP 规则，改为按分片合并规则管理" % len(legacy))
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


def autostart_target() -> str:
    """读取开机自启动任务当前指向的可执行文件路径；没有任务时返回空字符串。"""
    rc, out = run_hidden([
        system_exe("schtasks"), "/query", "/tn", "IPAutoBlock", "/xml", "ONE",
    ], timeout=30)
    if rc != 0:
        return ""
    match = re.search(r"<Command>(.*?)</Command>", out, re.S | re.I)
    if not match:
        return ""
    return html.unescape(match.group(1)).strip()


def autostart_needs_refresh() -> bool:
    """安装包换了文件名或路径后，任务计划仍指向旧文件，需要重新创建。"""
    if not getattr(sys, "frozen", False):
        return False
    target = autostart_target()
    if not target:
        return True
    return os.path.normcase(os.path.abspath(target)) != os.path.normcase(
        os.path.abspath(sys.executable))


def single_instance_guard():
    """返回 (mutex_handle, 是否已存在实例)。

    CreateMutexW 在"已有一个高完整性实例、当前进程是标准权限"时会失败并返回
    ERROR_ACCESS_DENIED(5)，只认 ERROR_ALREADY_EXISTS(183) 会漏判、导致双开；
    但反过来，创建成功后不能再调用 OpenMutex 判断——那会打开自己刚创建的
    互斥量，永远得到"已存在"（1.3.0 就是这么误报的）。
    """
    global _MUTEX_HANDLE
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        # CreateMutexW 成功时不会把 last error 清零，必须先手动重置，
        # 否则线程里残留的 183/5 会让新进程误判"已有实例"。
        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
        if handle:
            _MUTEX_HANDLE = handle
            return handle, ctypes.get_last_error() == 183
        # 创建失败：5 = 同名对象存在但无权限；其余情况用 OpenMutex 复核，
        # 避免"没有创建 Global 对象权限"被当成"程序已在运行"。
        return None, another_instance_running()
    except Exception:
        return None, False


_MUTEX_HANDLE = None


def another_instance_running() -> bool:
    """检测是否已有实例持有互斥量（标准权限也能打开 SYNCHRONIZE）。

    OpenMutex 返回 ERROR_ACCESS_DENIED(5) 说明对象确实存在、只是权限不足，
    同样算"已有实例"；ERROR_FILE_NOT_FOUND(2) 才是真的没有。
    """
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenMutexW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.OpenMutexW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        ctypes.set_last_error(0)
        handle = kernel32.OpenMutexW(0x00100000, False, MUTEX_NAME)
        err = ctypes.get_last_error()
        if handle:
            kernel32.CloseHandle(handle)
            return True
        return err == 5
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
