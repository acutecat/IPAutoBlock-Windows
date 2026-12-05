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
import socket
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
    "account_attempts": (1, 100000),
    "account_minutes": (1, 10080),
}

# 防御性上限：互联网扫描会不断制造随机用户名/来源地址，不能让它无限占用内存。
MAX_FAIL_SOURCES = 10000
MAX_ACCOUNT_KEYS = 5000

DEFAULT_CONFIG = {
    "auto": {"enabled": True, "attempts": 10, "minutes": 5, "expiry": True,
             "days": 1, "guard_account": True, "account_attempts": 5,
             "account_minutes": 10},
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
            params = "--wait-instance"
        else:
            target = sys.executable
            params = '"%s" --wait-instance' % os.path.abspath(sys.argv[0])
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


class ConfigError(RuntimeError):
    """配置未成功加载，拒绝覆盖原文件或据此重写防火墙。"""
    pass


def normalize_ip(text: str) -> str:
    """规范化单个 IP；IPv4-mapped IPv6 统一回 IPv4，避免同一来源被算成两个地址。"""
    addr = ipaddress.ip_address(str(text or "").strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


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
        return normalize_ip(s)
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


def is_private_or_loopback(addr: str) -> bool:
    """判断是否与不应自动封锁的本机/内网地址有交集。

    原来的实现只取范围/网段的第一个地址，像 8.8.8.8-10.0.0.1 这种跨私网
    的条目会漏判；这里用网段交集判断，任何一段落在私网/回环/链路本地都算。
    """
    try:
        normalize_addr(addr)
    except AddrError:
        return False
    for private_net in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
        "192.168.0.0/16", "198.18.0.0/15",
        "::/128", "::1/128", "fc00::/7", "fe80::/10",
        "::ffff:10.0.0.0/104", "::ffff:172.16.0.0/108",
        "::ffff:192.168.0.0/112", "::ffff:127.0.0.0/104",
    ):
        if addr_overlap(addr, private_net):
            return True
    return False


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
    if value is None:
        return result
    if not isinstance(value, list):
        if warnings is not None:
            warnings.append("%s 名单字段类型异常，已忽略" % kind)
        return result
    invalid = 0
    for item in value:
        if not isinstance(item, dict):
            invalid += 1
            continue
        try:
            addr = normalize_addr(str(item.get("addr", "")))
        except (AddrError, TypeError, ValueError):
            invalid += 1
            continue
        if not addr or addr in seen:
            invalid += 1
            continue
        if is_full_range(addr):
            # 全地址段一旦进入防火墙会切断所有网络；配置被手工改坏时
            # 也必须当成无效条目，而不是把它当成“用户封锁了全部地址”。
            invalid += 1
            if warnings is not None:
                warnings.append("%s 中的全地址段 %s 已忽略" % (kind, addr))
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
    if invalid and warnings is not None:
        warnings.append("%s 名单中有 %d 条无效或重复记录，已跳过" % (kind, invalid))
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
        # Windows 的账户锁定按用户名累计，单 IP 阈值挡不住多 IP 分摊攻击。
        "guard_account": _bool_value(auto.get("guard_account"), True),
        "account_attempts": _int_value(auto.get("account_attempts"), 5,
                                       *LIMITS["account_attempts"]),
        "account_minutes": _int_value(auto.get("account_minutes"), 10,
                                      *LIMITS["account_minutes"]),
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
        self.load_ok = True
        self.load_source = ""
        self.load_error = ""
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
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                return
            data = _sanitize_config(parsed)
            # 损坏的名单不要轮转进快照，否则反复启动会把还能用的旧快照挤出保留窗口。
            if not self._block_data_ok(parsed, data) or not self._allow_data_ok(parsed, data):
                return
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

    def _candidate_paths(self):
        candidates = [self.path, self.backup_path]
        try:
            if BACKUP_DIR.exists():
                candidates.extend(sorted(BACKUP_DIR.glob("config-*.json"), reverse=True)[:10])
        except OSError:
            pass
        seen, result = set(), []
        for path in candidates:
            key = str(path).lower()
            if key not in seen:
                seen.add(key)
                result.append(path)
        return result

    @staticmethod
    def _block_data_ok(raw, data) -> bool:
        """判断封锁名单是否被完整解析。

        合法 JSON 里出现 "block": {} 这类字段类型错误时，不能把空结果当成
        “用户清空了名单”，否则下一次校准会删除全部防火墙规则。
        """
        if "block" not in raw:
            # 配置文件存在但完全没有 block 字段，通常是写入中断/手工清空，
            # 不能当成“用户清空了名单”去删除防火墙规则。
            return False
        raw_block = raw.get("block")
        if not isinstance(raw_block, list):
            return False
        return not raw_block or bool(data.get("block"))

    @staticmethod
    def _allow_data_ok(raw, data) -> bool:
        """白名单损坏时同样暂停写防火墙，避免把原本允许的地址封掉。"""
        if "allow" not in raw:
            return True
        raw_allow = raw.get("allow")
        if not isinstance(raw_allow, list):
            return False
        return not raw_allow or bool(data.get("allow"))

    def _load(self):
        candidates = self._candidate_paths()
        found_file = False
        errors = []
        fallback_data = None
        fallback_note = ""
        for candidate in candidates:
            try:
                if not candidate.exists():
                    continue
                found_file = True
                text = candidate.read_text(encoding="utf-8")
                raw = json.loads(text)
                if not isinstance(raw, dict):
                    errors.append("%s 不是 JSON 对象" % candidate.name)
                    continue
                # 兼容只有 expiry_minutes 的旧配置。
                raw = copy.deepcopy(raw)
                raw_auto = raw.get("auto") if isinstance(raw.get("auto"), dict) else {}
                if "days" not in raw_auto and "expiry_minutes" in raw_auto:
                    mins = _int_value(raw_auto.get("expiry_minutes"), 1440, 1, 5256000)
                    raw_auto["days"] = max(1, (mins + 1439) // 1440)
                    raw["auto"] = raw_auto
                warnings = []
                data = _sanitize_config(raw, warnings)
                if not self._block_data_ok(raw, data) or not self._allow_data_ok(raw, data):
                    errors.append("%s 的白名单/封锁名单字段损坏或全部无效" % candidate.name)
                    # 保留可解析的自动封锁/白名单设置，但 load_ok=False，
                    # 后续禁止保存和防火墙校准，避免空 block/allow 覆盖规则。
                    if fallback_data is None:
                        fallback_data = data
                        fallback_note = "；".join(warnings[:3])
                    continue
                self.load_ok = True
                self.load_error = ""
                self.load_source = str(candidate)
                self._last_text = text
                if candidate != self.path:
                    self.load_note = "主配置无法读取，已从 %s 恢复" % candidate.name
                else:
                    self.load_note = ""
                if warnings:
                    note = "；".join(warnings[:3]) + ("…" if len(warnings) > 3 else "")
                    self.load_note = (self.load_note + "；" if self.load_note else "") + note
                return data
            except Exception as exc:
                errors.append("%s: %s" % (candidate.name, exc))
        if not found_file:
            # 全新安装：没有配置是合法的空配置；但首次写防火墙前必须先确认
            # 本机地址并认领可能残留的旧规则，避免把旧保护当成空名单清掉。
            self.load_ok = True
            self.load_source = "default"
            self.load_note = "未找到 config.json，按首次运行处理；如防火墙仍有规则会自动认领"
            return copy.deepcopy(DEFAULT_CONFIG)
        self.load_ok = False
        self.load_source = ""
        self.load_error = "；".join(errors[:3]) or "配置无法读取"
        note = "配置无法读取或封锁名单损坏，已使用默认设置；已暂停写配置和防火墙校准。"
        if fallback_note:
            note = "封锁名单损坏，已保留其余可解析设置；已暂停写配置和防火墙校准。"
            note += "；" + fallback_note
        self.load_note = note
        return fallback_data if fallback_data is not None else copy.deepcopy(DEFAULT_CONFIG)

    @property
    def cfg(self):
        with self.lock:
            return copy.deepcopy(self.data)

    def config_missing(self) -> bool:
        """主配置是否不可用（不存在、损坏回退到备份/快照，或全新安装）。

        程序运行期间 config.json 可能被手工删除/被清理工具删除；也可能主文件
        损坏而这次是从备份恢复的。只要主文件不是当前可信来源，就不能把一份
        内存里的空名单直接写进防火墙——必须按“首次运行”的口径先认领旧规则。
        """
        with self.lock:
            return (self.load_source != str(self.path)
                    or not self.path.exists())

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
            if not self.load_ok:
                raise ConfigError(
                    "配置未成功加载，已阻止覆盖原文件；请先修复或恢复 config.json")
            text = json.dumps(self.data, ensure_ascii=False, indent=2)
            # .bak 直接用上一次有效的内存快照，避免每次保存都回读并解析整份旧文件。
            if self._last_text is not None and self.path.exists():
                try:
                    self.backup_path.write_text(self._last_text, encoding="utf-8")
                except OSError:
                    pass
            # 唯一临时文件名，避免单实例失效或多进程时互相覆盖同一个 .tmp。
            fd, tmp_name = tempfile.mkstemp(prefix="config-", suffix=".tmp",
                                             dir=str(self.path.parent))
            tmp = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(text)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(str(tmp), str(self.path))
            finally:
                try:
                    tmp.unlink()
                except OSError:
                    pass
            self._last_text = text
            # 一旦本进程成功写过主配置，就不再是“全新安装无配置”状态；
            # 否则用户清空名单后可能被 include_block 逻辑从防火墙旧规则里恢复回来。
            self.load_source = str(self.path)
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
            try:
                self.save()
            except Exception:
                self.data[kind].pop()
                raise
            return True

    def remove_entry(self, kind: str, addr: str):
        with self.lock:
            previous = self.data[kind]
            self.data[kind] = [x for x in previous if x.get("addr") != addr]
            changed = len(self.data[kind]) != len(previous)
            if changed:
                try:
                    self.save()
                except Exception:
                    self.data[kind] = previous
                    raise
            return changed

    def update_entry(self, kind: str, addr: str, **fields):
        with self.lock:
            for item in self.data[kind]:
                if item.get("addr") == addr:
                    previous = copy.deepcopy(item)
                    item.update(fields)
                    try:
                        self.save()
                    except Exception:
                        item.clear()
                        item.update(previous)
                        raise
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
                try:
                    self.save()
                except Exception:
                    added_addrs = {x.get("addr") for x in added}
                    self.data[kind] = [x for x in self.data[kind]
                                       if x.get("addr") not in added_addrs]
                    raise
            return added

    def remove_entries(self, kind: str, addrs):
        """批量移除名单记录，只写一次配置文件。返回实际移除的记录。"""
        with self.lock:
            previous = self.data[kind]
            targets = set(addrs)
            removed = [x for x in previous if x.get("addr") in targets]
            if removed:
                self.data[kind] = [x for x in previous if x.get("addr") not in targets]
                try:
                    self.save()
                except Exception:
                    self.data[kind] = previous
                    raise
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


def firewall_remove_block_rules(preserve=None):
    """删除全部封锁规则（含分片）；preserve 中的规则名保持不动。"""
    preserve = set(preserve or ())
    preserve_ps = ",".join("'%s'" % str(x).replace("'", "''")
                           for x in sorted(preserve))
    script = _firewall_script([
        "$preserve = @(%s)" % preserve_ps,
        "$existing = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { "
        "($_.Name -like 'IPAutoBlock[_]Block[_]*' -or $_.DisplayName -like 'IPAutoBlock[_]Block[_]*') "
        "-and ($preserve -notcontains $_.Name) -and ($preserve -notcontains $_.DisplayName) })",
        "if ($existing.Count -gt 0) { $existing | Remove-NetFirewallRule -ErrorAction Stop }",
        "$left = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { "
        "($_.Name -like 'IPAutoBlock[_]Block[_]*' -or $_.DisplayName -like 'IPAutoBlock[_]Block[_]*') "
        "-and ($preserve -notcontains $_.Name) -and ($preserve -notcontains $_.DisplayName) })",
        "if ($left.Count -ne 0) { throw 'firewall rules still exist after removal' }",
    ])
    rc, out = _run_ps_script(script, timeout=120)
    if rc != 0:
        return False, (out or "")[:600]
    return True, ""


def firewall_set_scope(addrs, preserve=None):
    """把封锁名单写进分片规则的作用域。

    Windows 防火墙一条规则只能覆盖一个方向，因此每个分片是"入站 + 出站"一对；
    每片最多 SCOPE_CHUNK 个地址，第 1 片沿用旧规则名，升级时不需要额外迁移。
    名单变短时，多余的分片规则会在同一次脚本里删除；preserve 中的旧规则保留。
    """
    addrs = list(dict.fromkeys(str(a) for a in (addrs or []) if a))
    preserve = set(preserve or ())
    if not addrs:
        return firewall_remove_block_rules(preserve)
    chunks = [addrs[i:i + SCOPE_CHUNK] for i in range(0, len(addrs), SCOPE_CHUNK)]
    pairs = _chunk_rule_pairs(len(chunks))
    desired = [name for pair in pairs for name in pair]
    preserve_ps = ",".join("'%s'" % str(x).replace("'", "''")
                           for x in sorted(preserve))
    lines = ["$desired = @(%s)" % ", ".join(_ps_literal(n) for n in desired),
             "$preserve = @(%s)" % preserve_ps]
    for index, chunk in enumerate(chunks, 1):
        var = "$ips%d" % index
        lines.append("%s = @(" % var)
        lines.append(",\n".join("    " + _ps_literal(a) for a in chunk))
        lines.append(")")
        in_name, out_name = pairs[index - 1]
        lines.append("$specs%d = @(@{ Name = %s; Direction = 'Inbound' }, "
                     "@{ Name = %s; Direction = 'Outbound' })"
                     % (index, _ps_literal(in_name), _ps_literal(out_name)))
        lines.append("foreach ($spec in $specs%d) {" % index)
        lines.append("  $rule = @(Get-NetFirewallRule -Name $spec.Name "
                     "-ErrorAction SilentlyContinue | Select-Object -First 1)")
        lines.append("  $vf0 = @($rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue)")
        lines.append("  if ($rule.Count -gt 0 -and $vf0.Count -eq 0) { "
                     "Remove-NetFirewallRule -InputObject $rule -ErrorAction Stop; $rule = @() }")
        lines.append("  if ($rule.Count -gt 0) {")
        lines.append("    Set-NetFirewallRule -Name $rule.Name -Enabled True "
                     "-Direction $spec.Direction -Action Block -Profile Any")
        # Set-NetFirewallRule 不保证提供 -RemoteAddress（地址过滤器是独立对象），
        # 用 Set-NetFirewallAddressFilter 显式更新，避免旧规则升级时全部失败。
        lines.append("    $rule | Get-NetFirewallAddressFilter -ErrorAction Stop | "
                     "Set-NetFirewallAddressFilter -RemoteAddress %s" % var)
        lines.append("  } else {")
        lines.append("    New-NetFirewallRule -Name $spec.Name -DisplayName $spec.Name "
                     "-Direction $spec.Direction -Action Block -Enabled True -Profile Any "
                     "-RemoteAddress %s | Out-Null" % var)
        lines.append("  }")
        lines.append("  $verify = @(Get-NetFirewallRule -Name $spec.Name "
                     "-ErrorAction Stop | Select-Object -First 1)")
        lines.append("  if ($verify.Count -ne 1) { throw 'firewall verify failed: missing rule' }")
        lines.append("  if ($verify.Direction -ne $spec.Direction -or -not $verify.Enabled "
                     "-or $verify.Action -ne 'Block' -or $verify.Profile -ne 'Any') { "
                     "throw 'firewall verify failed: direction/enabled/action/profile' }")
        lines.append("  $vf = $verify | Get-NetFirewallAddressFilter -ErrorAction Stop")
        lines.append("  $actual = @($vf.RemoteAddress)")
        lines.append("  $expected = @(%s | ForEach-Object { $_.ToString().Trim() })" % var)
        lines.append("  $expectedNorm = @($expected | ForEach-Object { "
                     "$_ -replace '/32$','' -replace '/128$','' } | Sort-Object)")
        lines.append("  $actualNorm = @($actual | ForEach-Object { "
                     "$_.ToString().Trim() -replace '/32$','' -replace '/128$','' } | Sort-Object)")
        lines.append("  if ($actual.Count -ne $expected.Count -or "
                     "($expectedNorm -join '|') -ne ($actualNorm -join '|')) { "
                     "throw 'firewall verify failed: remote address mismatch' }")
        lines.append("}")
    # 先写 desired，再删多余分片；中途失败时旧规则仍然存在，不会出现“先删后建”的空窗。
    lines.extend([
        "$stale = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { "
        "($_.Name -like 'IPAutoBlock[_]Block[_]*' -or $_.DisplayName -like 'IPAutoBlock[_]Block[_]*') "
        "-and ($desired -notcontains $_.Name) "
        "-and ($preserve -notcontains $_.Name) -and ($preserve -notcontains $_.DisplayName) })",
        "if ($stale.Count -gt 0) { $stale | Remove-NetFirewallRule -ErrorAction Stop }",
        "$left = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { "
        "($_.Name -like 'IPAutoBlock[_]Block[_]*' -or $_.DisplayName -like 'IPAutoBlock[_]Block[_]*') "
        "-and ($desired -notcontains $_.Name) "
        "-and ($preserve -notcontains $_.Name) -and ($preserve -notcontains $_.DisplayName) })",
        "if ($left.Count -ne 0) { throw 'firewall stale rule cleanup failed' }",
    ])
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
            "$targets = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { "
            "$names -contains $_.DisplayName -or $names -contains $_.Name })",
            "if ($targets.Count -gt 0) { $targets | Remove-NetFirewallRule -ErrorAction Stop }",
            "$left = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { "
            "$names -contains $_.DisplayName -or $names -contains $_.Name })",
            "if ($left.Count -ne 0) { throw 'firewall rules still exist after delete' }",
        ])
        ok, msg = _run_ps_script(script, timeout=240)
        if not ok:
            return False, msg
    return True, ""


def firewall_rules_metadata():
    """返回 (规则字典, 错误)，字典键为规则 Name。

    每条规则包含 name / display / remote / direction / enabled / action / profile。
    查询失败时返回 (None, 错误)，调用方必须区分“没有规则”和“读不到规则”，否则
    一次查询失败就可能被误判成空名单并清空防火墙。
    """
    script = _firewall_script([
        # Get-NetFirewallRule -DisplayName 在没有任何匹配时会抛
        # "No MSFT_NetFirewallRule objects found"，在全新机器上会被误判成
        # 读取失败。这里先取全部规则再按 Name/DisplayName 过滤，空集合是正常结果。
        "$rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { "
        "$_.Name -like 'IPAutoBlock[_]*' -or $_.DisplayName -like 'IPAutoBlock[_]*' })",
        "foreach ($rule in $rules) {",
        "  $filter = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue",
        "  $remote = if ($filter) { ($filter.RemoteAddress -join ';') } else { '' }",
        "  \"$($rule.Name)`t$($rule.DisplayName)`t$($rule.Direction)`t$($rule.Enabled)`t$($rule.Action)`t$($rule.Profile)`t$remote\"",
        "}",
    ])
    ok, out = _run_ps_script(script, timeout=90)
    if not ok:
        return None, out or "读取防火墙规则失败"
    rules = {}
    bad_lines = 0
    for line in out.splitlines():
        # PowerShell 重定向输出的首行可能带 UTF-8 BOM；先去掉，避免规则名
        # 匹配失败后把真实存在的规则当成“没有规则”。
        line = line.lstrip("\ufeff")
        # 不能对整行 strip：远端地址为空时最后一个字段就是空串，strip 会
        # 把结尾的制表符一起删掉，规则会被误判成“不存在”。
        if not line.strip():
            continue
        parts = line.rstrip("\r").split("\t")
        if len(parts) < 7:
            if "IPAutoBlock_" in line:
                bad_lines += 1
            continue
        name, display, direction, enabled, action, profile, remote = parts[:7]
        name, display = name.strip(), display.strip()
        if not (name.startswith("IPAutoBlock_") or display.startswith("IPAutoBlock_")):
            continue
        rules[name or display] = {
            "name": name,
            "display": display or name,
            "direction": direction.strip(),
            "enabled": enabled.strip().lower() in ("true", "1"),
            "action": action.strip(),
            "profile": profile.strip(),
            "remote": remote.strip(),
        }
    if bad_lines:
        return None, "有 %d 条防火墙规则输出无法解析" % bad_lines
    return rules, ""


def firewall_list_our_rules():
    """枚举本工具创建的防火墙规则名。"""
    rules, _error = firewall_rules_metadata()
    return set(rules or ())


def firewall_rules_detail():
    """返回 {规则名: 远端地址}，只枚举本工具自己的规则。

    以前用 `netsh show rule name=all` 再解析中英文标签，规则多时慢，
    而且依赖标签语言和换行；现在只取 IPAutoBlock_* 的规则和地址过滤器，
    输出用制表符分隔，不受系统语言影响。
    """
    rules, _error = firewall_rules_metadata()
    if rules is None:
        return {}
    return {name: info["remote"] for name, info in rules.items()}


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


def firewall_scope_state(addrs):
    """比较当前规则与期望名单，返回 ("ok"|"drift"|"unknown", 说明)。

    unknown 表示规则查询失败，不能据此重写防火墙；drift 才表示规则确实丢失、
    方向/启用/动作错误或分片不一致。
    """
    rules, error = firewall_rules_metadata()
    if rules is None:
        return "unknown", error or "读取防火墙规则失败"
    expected_addrs = list(dict.fromkeys(str(a) for a in (addrs or []) if a))
    chunks = [expected_addrs[i:i + SCOPE_CHUNK]
              for i in range(0, len(expected_addrs), SCOPE_CHUNK)]
    pairs = _chunk_rule_pairs(len(chunks))
    desired = {name for pair in pairs for name in pair}
    current = {str(info.get("name") or name): info for name, info in rules.items()
               if (name.startswith(BLOCK_RULE_PREFIX)
                   or str(info.get("name") or "").startswith(BLOCK_RULE_PREFIX))}
    unreadable = sorted(name for name, info in current.items() if not info.get("remote"))
    if unreadable:
        return "unknown", "以下规则无法读取远端地址：%s" % "、".join(unreadable[:6])
    if set(current) != desired:
        return "drift", "封锁规则分片或数量不一致"
    for index, chunk in enumerate(chunks, 1):
        in_name, out_name = pairs[index - 1]
        expected, expected_invalid = split_remote_addresses(";".join(chunk))
        if expected_invalid:
            return "drift", "期望地址中有无法识别的条目"
        for name, direction in ((in_name, "inbound"), (out_name, "outbound")):
            info = current.get(name)
            if not info:
                return "drift", "缺少规则 %s" % name
            if str(info.get("direction", "")).lower() != direction:
                return "drift", "%s 方向错误" % name
            if not info.get("enabled"):
                return "drift", "%s 未启用" % name
            if str(info.get("action", "")).lower() != "block":
                return "drift", "%s 动作不是 Block" % name
            profile = str(info.get("profile", "") or "").strip().lower()
            if profile != "any":
                return "drift", "%s 作用域不是 Any" % name
            actual, invalid = split_remote_addresses(info.get("remote", ""))
            if invalid or set(actual) != set(expected):
                return "drift", "%s 远端地址不一致" % name
    return "ok", ""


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


def normalize_user(name: str) -> str:
    """把账户名归一化到同一比较口径：去掉域/计算机前缀、大小写差异。

    PC\\Alice、.\\alice、alice 都归一为 alice。
    邮箱形式保留原样（小写），由 Manager.account_key 再按本机微软账户映射。
    """
    text = str(name or "").strip()
    if not text:
        return ""
    if "\\" in text:
        text = text.rsplit("\\", 1)[1]
    text = text.strip().lstrip(".").strip()
    return text.lower()


def parse_security_events(xml_text: str):
    """解析 wevtutil 输出的 XML，返回登录失败事件。

    IpAddress 为空或为 "-" 的记录也会保留（ip 为空、no_source=True），
    它们不能用于封锁 IP，但必须参与账户维度的失败统计，否则会漏掉
    Windows 账户锁定计数中真实存在的失败。
    """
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
        raw_ip = (data.get("IpAddress") or "").strip()
        no_source = not raw_ip or raw_ip == "-"
        user = (data.get("TargetUserName") or data.get("TargetUser") or "").strip()
        events.append({
            "record_id": int(m_rid.group(1)),
            "time": when,
            "event_id": int(m_id.group(1)),
            "ip": "" if no_source else raw_ip,
            "no_source": no_source,
            "user": user,
            "user_key": normalize_user(user),
            "logon_type": (data.get("LogonType") or "").strip(),
        })
    events.sort(key=lambda e: e["record_id"])
    return events


def failures_xpath(minutes: int = 0, after_record_id=None) -> str:
    """构造登录失败事件 XPath，支持按时间窗口和 EventRecordID 增量续读。

    增量续读也必须带时间窗口；否则启动后的空基线会从最老的事件开始回放，
    把很久以前的失败重新计入账户/IP 统计。
    """
    parts = ["(EventID=4625 or EventID=4771)"]
    if minutes and minutes > 0:
        parts.append("TimeCreated[timediff(@SystemTime) <= %d]" % (int(minutes) * 60000))
    if after_record_id is not None:
        parts.append("EventRecordID > %d" % int(after_record_id))
    return "*[System[%s]]" % " and ".join(parts)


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
    """按来源 IP 汇总失败次数，返回 [{ip, count, users, first, last}]，次数多的在前。

    无来源 IP 的记录归入「（本机/无来源）」一组，保证列表和统计都看得见。
    """
    stat = {}
    for ev in events:
        key = ev.get("ip") or "（本机/无来源）"
        item = stat.setdefault(key, {"ip": key, "count": 0, "users": set(),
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
                if not self.mgr.store.load_ok:
                    wait = 20
                elif cfg.get("enabled"):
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
        if _bool_value(cfg.get("guard_account"), True):
            # 账户窗口可能比单 IP 窗口更长，回溯时要覆盖完整窗口。
            minutes = max(minutes, _int_value(cfg.get("account_minutes"), 10,
                                              *LIMITS["account_minutes"]))
        now = time.time()
        incremental = self.last_record_id is not None and now - self._last_baseline_check < 60
        if incremental:
            # 正序按记录号分批续读；即使一次超过 5000 条，下一轮也能从断点继续。
            # 时间窗口必须保留，避免空基线/日志清空后回放历史事件。
            xpath = failures_xpath(minutes, after_record_id=self.last_record_id)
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
        # wevtutil /rd:true 返回的是最新在前；统计和处理必须按记录号从旧到新，
        # 否则 last_record_id 会在同一批里被后面的旧事件“倒退”，导致重复计数。
        events.sort(key=lambda e: e["record_id"])
        if self.last_record_id is None:
            newest = events[-1]["record_id"]
            if len(events) >= 2000:
                self.mgr.log("[警告] 启动回溯达到 2000 条上限，更早的历史事件未纳入本次统计")
            if self.backfill(events, minutes):
                self.last_record_id = newest
            return
        if events[-1]["record_id"] < self.last_record_id:
            # 日志被清空/轮转：重置基线后继续处理本批事件，避免"清一次日志"
            # 就把刚刚发生的失败记录整段丢掉。
            self.last_record_id = 0
            self.mgr.log("[信息] 安全日志已清空或轮转，已重建基线并继续统计当前窗口内事件")
        fresh = [e for e in events if e["record_id"] > self.last_record_id]
        if not fresh:
            return
        processed = 0
        for e in fresh:
            try:
                self.mgr.on_failed_login(e["ip"], e["time"], e["user"],
                                         e["logon_type"], e["event_id"])
            except Exception as exc:
                # 不推进 last_record_id 到失败事件之后；下一轮会从这条重试，
                # 避免一条异常把同批剩余事件永久丢掉。
                self.mgr.last_error = "处理安全日志事件失败：%s" % exc
                self.mgr.log("[错误] 处理安全日志事件 #%s 失败，下一轮将重试：%s"
                             % (e.get("record_id"), exc))
                return
            self.last_record_id = e["record_id"]
            processed += 1
        if processed:
            self.mgr.notify_change()

    def backfill(self, events, minutes):
        """首次连接时把统计窗口内已发生的失败事件计入，避免"重启后看不到之前的攻击"。"""
        cutoff = datetime.now().astimezone() - timedelta(minutes=minutes)
        hist = [e for e in events if e["time"] >= cutoff]
        if not hist:
            self.mgr.log("[信息] 已连接安全日志，开始监视登录失败事件")
            return True
        previous_id = None
        for e in hist:
            try:
                self.mgr.on_failed_login(e["ip"], e["time"], e["user"],
                                         e["logon_type"], e["event_id"])
            except Exception as exc:
                # 已成功处理的事件推进基线；失败事件下一轮重试，避免整段重复。
                if previous_id is not None:
                    self.last_record_id = previous_id
                self.mgr.last_error = "回溯安全日志事件失败：%s" % exc
                self.mgr.log("[错误] 回溯安全日志事件 #%s 失败，下一轮将重试：%s"
                             % (e.get("record_id"), exc))
                return False
            previous_id = e["record_id"]
        ips = len({e["ip"] for e in hist if e["ip"]})
        self.mgr.log("[信息] 已连接安全日志，回溯最近 %d 分钟的失败事件 %d 条（%d 个来源地址）"
                     % (minutes, len(hist), ips))
        self.mgr.notify_change()
        return True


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
                if not self.mgr.store.load_ok:
                    wait = 20
                elif cfg.get("enabled"):
                    self.poll(cfg)
                    self.mgr.dos_error = ""
                    wait = 3
                else:
                    wait = 15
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
            try:
                fip = normalize_ip(fip)
            except ValueError:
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
        # 账户维度：Windows 的锁定计数按账户名累计，必须独立于按 IP 的队列。
        self.fails_by_user = defaultdict(deque)
        self._account_alerted = {}
        self._account_aliases = {}
        self._aliases_loaded = 0.0
        self._account_overflow_warned = 0.0
        self.local_accounts = set()
        self._accounts_loaded = 0.0
        self._accounts_lock = threading.Lock()
        self.last_account_alert = ""
        self._state_lock = threading.RLock()
        self.local_ips = set()
        self._local_loaded = 0.0
        self._local_ips_confirmed = False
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
        # 远端地址读不出来的规则名：任何一次自动重试/周期校准都必须保留，
        # 不能因为重试时没带 preserve 就把可能是唯一保护的规则删掉。
        self._preserve_rules = set()
        self._last_reconcile = 0.0
        self._last_scope_warn = 0.0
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
        threading.Thread(target=self.refresh_local_accounts, daemon=True,
                         name="LocalAccountRefresh").start()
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
        # 等后台校准线程退出；否则它可能在 UI 已经关闭后还在写防火墙，
        # 退出阶段只留下半套规则。
        for thread, label in ((self._sweeper, "防火墙校准"),
                              (self.watcher, "安全日志"),
                              (self.dos, "DoS 监视"),
                              (self._sync_thread, "防火墙同步")):
            if thread is not None and thread.is_alive():
                thread.join(timeout=max(0.1, flush_timeout))
                if thread.is_alive():
                    self.log("[警告] %s线程未在退出等待时间内结束" % label)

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
            ips = {"127.0.0.1", "::1"}
            # rc == 0 只能说明命令执行完；如果输出里只有回环地址，仍可能是
            # 策略拦截/权限不足导致的空结果，不能用它推断“本机没有内网地址”。
            confirmed = False
            if rc == 0:
                for line in out.splitlines():
                    try:
                        ip = normalize_ip(line.strip())
                        ips.add(ip)
                        if not ipaddress.ip_address(ip).is_loopback:
                            confirmed = True
                    except ValueError:
                        continue
            # PowerShell 不可用/被策略拦截时，用主机名解析兜底，至少避免把本机
            # 的主机地址当成外部来源写进防火墙。
            try:
                for info in socket.getaddrinfo(socket.gethostname(), None):
                    try:
                        ip = normalize_ip(info[4][0])
                        ips.add(ip)
                        if not ipaddress.ip_address(ip).is_loopback:
                            # 拿到了真实主机地址，即使 PowerShell 失败也可确认。
                            confirmed = True
                    except ValueError:
                        continue
            except OSError:
                pass
            if ips:
                self.local_ips = ips
            self._local_ips_confirmed = confirmed
            # 失败也做短时间退避，避免每个登录失败事件都启动一次 PowerShell。
            self._local_loaded = time.time()

    def refresh_local_accounts(self):
        """缓存本机启用的账户名，用于判断某个账户是否真的会被 Windows 锁定。"""
        if time.time() - self._accounts_loaded < 3600:
            return
        with self._accounts_lock:
            if time.time() - self._accounts_loaded < 3600:
                return
            rc, out = run_hidden([
                system_exe("powershell"), "-NoProfile", "-NonInteractive", "-Command",
                "Get-LocalUser -ErrorAction SilentlyContinue | "
                "Where-Object { $_.Enabled } | ForEach-Object { $_.Name }",
            ], timeout=45)
            names = set()
            if rc == 0:
                for line in out.splitlines():
                    name = normalize_user(line)
                    if name:
                        names.add(name)
            current = normalize_user(os.environ.get("USERNAME", ""))
            if current:
                names.add(current)
            self.local_accounts = names
            self._accounts_loaded = time.time()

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

    def _config_ready(self) -> bool:
        if self.store.load_ok:
            return True
        self.log("[错误] 配置未成功加载，已暂停修改名单和防火墙；请先修复或恢复配置")
        return False

    def _unsafe_block_reason(self, addr: str) -> str:
        """自动/批量封锁的最后一道本机地址防护。"""
        if is_full_range(addr):
            return "该条目覆盖全部地址"
        local = addr_hits_any(addr, self.local_ips)
        if local:
            return "该条目包含本机地址 %s" % local
        if not self._local_ips_confirmed and is_private_or_loopback(addr):
            return "本机地址尚未确认，暂不自动封锁内网/回环地址"
        return ""

    def local_ips_ready(self) -> bool:
        """本机地址是否已经成功确认；未确认时手动封锁需要额外提示。"""
        return bool(self._local_ips_confirmed)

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
    def _sync_firewall(self, force: bool = False, preserve=None):
        """把配置中的全部封锁地址写入分片规则的作用域。"""
        preserve = set(preserve or ()) | set(self._preserve_rules)
        if not self.store.load_ok:
            return False, "配置未成功加载，已拒绝用空名单覆盖防火墙"
        with self._sync_cond:
            start_generation = self._sync_generation
        with self._firewall_lock:
            # 进锁后再做一次原子快照：Store.reload 可能刚把 load_ok 置为
            # False 或把 data 回退成空配置，不能拿它去覆盖防火墙。
            with self.store.lock:
                if not self.store.load_ok:
                    return False, "配置未成功加载，已拒绝用空名单覆盖防火墙"
                addrs = list(dict.fromkeys(
                    a.get("addr") for a in self.store.data.get("block", [])
                    if a.get("addr")))
                missing = self.store.config_missing()
            if not force and missing and not addrs:
                return False, "配置文件缺失，已拒绝按空名单覆盖防火墙"
            if missing and not addrs and not self._local_ips_confirmed:
                return False, "配置文件缺失且本机地址尚未确认，已拒绝按空名单覆盖防火墙"
            digest = hashlib.sha256("\n".join(addrs).encode("utf-8")).hexdigest()
            if not force and not self._sync_last_error and digest == self._applied_scope_hash:
                with self._sync_cond:
                    self._sync_last_error = ""
                    if (not self._sync_busy
                            and self._sync_generation == start_generation):
                        self._sync_completed = start_generation
                return True, ""
            if preserve:
                try:
                    ok, msg = firewall_set_scope(addrs, preserve=preserve)
                except Exception as exc:                    # pragma: no cover
                    ok, msg = False, str(exc)
            else:
                try:
                    ok, msg = firewall_set_scope(addrs)
                except Exception as exc:                    # pragma: no cover
                    ok, msg = False, str(exc)
            if ok:
                self._applied_scope_hash = digest
            # 直接调用（启动校准 / 定期漂移修复）也必须更新同步状态，
            # 否则后台已经修好规则，界面仍会一直显示“防火墙同步失败/同步中”。
            with self._sync_cond:
                if ok:
                    self._sync_last_error = ""
                    self._sync_last_success = datetime.now()
                    if (not self._sync_busy
                            and self._sync_generation == start_generation):
                        self._sync_completed = start_generation
                else:
                    self._sync_last_error = msg or "未知错误"
                self._sync_cond.notify_all()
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
            # 直接校准失败时 generation 可能已经等于 completed，仍必须显示失败；
            # 成功路径会清空 last_error，因此这里只按 last_error 判断。
            failed = bool(self._sync_last_error)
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
            if self._sync_last_error:
                return False, self._sync_last_error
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

    def _prepare_block_change(self):
        """配置缺失时，先认领旧规则，避免“新增一条封锁”把旧保护覆盖掉。"""
        if not self.store.config_missing() or self.store.entries("block"):
            return True, ""
        try:
            self.reconcile()
        except Exception as exc:
            self.log("[警告] 配置缺失时恢复防火墙规则失败：%s" % exc)
        if self.store.config_missing() and not self.store.entries("block"):
            try:
                rules, meta_error = firewall_rules_metadata()
            except Exception as exc:
                return False, "读取防火墙规则失败：%s" % exc
            if rules is None or rules:
                return False, ("配置文件缺失且防火墙仍有 IPAutoBlock 规则或状态未知，"
                               "已暂停修改名单：%s"
                               % (meta_error or "、".join(sorted(rules or [])[:5])))
        return True, ""

    def block(self, addr: str, note: str = "", source: str = "手动", expires: datetime | None = None):
        """加入封锁名单并更新合并规则作用域，返回 (是否新增, 提示)。"""
        if not self._config_ready():
            return False, "配置未成功加载，已暂停修改防火墙"
        if not is_admin():
            return False, "需要管理员权限才能修改封锁名单"
        ready, reason = self._prepare_block_change()
        if not ready:
            return False, reason
        addr = normalize_addr(addr)
        if self.is_allowed(addr):
            return False, "该地址在允许名单中，已跳过"
        # 本机地址可能刚变化（DHCP / VPN / 网卡切换）。自动封锁和 DoS 路径
        # 已经刷新过，手动路径也要在同一道防护上判定，避免把本机公网地址封掉。
        self.refresh_local_ips()
        if source != "手动" and not self._local_ips_confirmed:
            return False, "本机地址尚未确认，已暂停自动封锁，避免误封本机"
        unsafe = self._unsafe_block_reason(addr)
        if unsafe:
            return False, unsafe
        at = datetime.now()
        existing = self.store.find_entry("block", addr)
        if existing:
            if not existing.get("expires") and not expires:
                return False, "该地址已在封锁名单中"
            try:
                self.store.update_entry(
                    "block", addr,
                    expires=expires.isoformat(timespec="seconds") if expires else None)
            except Exception as exc:
                self.log("[错误] 更新封锁到期时间失败：%s" % exc)
                return False, "配置保存失败，未修改防火墙：%s" % exc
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
        try:
            self.store.add_entry("block", entry)
        except Exception as exc:
            self.log("[错误] 保存封锁配置失败：%s" % exc)
            return False, "配置保存失败，未修改防火墙：%s" % exc
        ok, msg = self._commit_firewall_change()
        if not ok:
            try:
                self.store.remove_entry("block", addr)
            except Exception as exc:
                self.log("[错误] 回滚封锁配置失败：%s" % exc)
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
        if not self._config_ready():
            return [], [(str((x or {}).get("addr", "")),
                         "配置未成功加载，已暂停修改防火墙") for x in entries]
        if not is_admin():
            return [], [(str((x or {}).get("addr", "")), "需要管理员权限才能修改防火墙")
                        for x in entries]
        ready, reason = self._prepare_block_change()
        if not ready:
            return [], [(str((x or {}).get("addr", "")), reason) for x in entries]
        self.refresh_local_ips()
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
                addr = normalize_addr(str((raw or {}).get("addr", "")))
            except (AddrError, AttributeError) as exc:
                skipped.append((str((raw or {}).get("addr", "")), str(exc)))
                continue
            source = str((raw or {}).get("source", "手动") or "手动")
            if source != "手动" and not self._local_ips_confirmed:
                skipped.append((addr, "本机地址尚未确认，已暂停自动封锁，避免误封本机"))
                continue
            unsafe = self._unsafe_block_reason(addr)
            if unsafe:
                skipped.append((addr, unsafe))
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
        try:
            added = self.store.add_entries("block", accepted)
        except Exception as exc:
            self.log("[错误] 批量保存封锁配置失败：%s" % exc)
            failed = [(x["addr"], "配置保存失败：%s" % exc) for x in accepted]
            return [], skipped + failed
        if not added:
            return [], skipped
        ok, msg = self._commit_firewall_change()
        if not ok:
            try:
                self.store.remove_entries("block", [x["addr"] for x in added])
            except Exception as exc:
                self.log("[错误] 回滚批量封锁配置失败：%s" % exc)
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
        if not self._config_ready():
            return False, "配置未成功加载，已暂停修改防火墙"
        addr = normalize_addr(addr)
        entry = self.store.find_entry("block", addr)
        if entry is None:
            return True, ""
        if not is_admin():
            return False, "需要管理员权限才能修改防火墙"
        try:
            self.store.remove_entry("block", addr)
        except Exception as exc:
            self.log("[错误] 保存解封配置失败：%s" % exc)
            return False, "配置保存失败，未修改防火墙：%s" % exc
        ok, msg = self._commit_firewall_change()
        if not ok:
            try:
                self.store.add_entries("block", [entry])
            except Exception as exc:
                self.log("[错误] 回滚解封配置失败：%s" % exc)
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
            ip = normalize_ip(ip)
        except ValueError:
            return
        if self._config_ready() is False:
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
    def refresh_account_aliases(self):
        """把当前登录用户的微软账户邮箱映射到本地 SAM 名。

        Windows 对同一账户的邮箱写法和 SAM 名写法共用同一个锁定计数器，
        但事件里的 TargetUserName 可能是 user@example.com，也可能是
        本地 SAM 名 Alice。这里读取当前用户自己的 IdentityCRL 注册表项做归并，
        不联网、不读取其他用户数据。
        """
        if time.time() - self._aliases_loaded < 600:
            return
        aliases = {}
        try:
            import winreg
            user = normalize_user(os.environ.get("USERNAME", ""))
            if user:
                key_path = r"Software\Microsoft\IdentityCRL\UserExtendedProperties"
                emails = []
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                    index = 0
                    while True:
                        try:
                            email = winreg.EnumKey(key, index)
                        except OSError:
                            break
                        index += 1
                        email = normalize_user(email)
                        if "@" in email:
                            emails.append(email)
                # 只在该用户下仅有一个微软账户邮箱时做映射，避免把多个
                # 应用登录过的邮箱错误合并到同一个本地账户。
                if len(emails) == 1:
                    aliases[emails[0]] = user
        except Exception:
            aliases = {}
        with self._state_lock:
            self._account_aliases = aliases
            self._aliases_loaded = time.time()

    def account_key(self, user: str) -> str:
        """账户比较键：去域前缀、小写，并把微软邮箱映射到本地 SAM 名。"""
        key = normalize_user(user)
        if not key:
            return ""
        self.refresh_account_aliases()
        with self._state_lock:
            return self._account_aliases.get(key, key)

    def _track_account_failure(self, user, when, ip, cfg):
        """按账户累计失败；达到阈值时封锁参与该账户的所有来源 IP。

        这是为了对齐 Windows 的账户锁定口径：攻击者用多个 IP 各试几次，
        单 IP 永远到不了阈值，但账户计数器仍然会被打满。
        """
        if not _bool_value(cfg.get("guard_account"), True):
            return
        key = self.account_key(user)
        if not key:
            return
        attempts = _int_value(cfg.get("account_attempts"), 5, *LIMITS["account_attempts"])
        window_minutes = _int_value(cfg.get("account_minutes"), 10,
                                    *LIMITS["account_minutes"])
        window = window_minutes * 60
        with self._state_lock:
            if key not in self.fails_by_user and len(self.fails_by_user) >= MAX_ACCOUNT_KEYS:
                self._prune_state()
            if key not in self.fails_by_user and len(self.fails_by_user) >= MAX_ACCOUNT_KEYS:
                now = time.time()
                if now - self._account_overflow_warned > 300:
                    self._account_overflow_warned = now
                    self.log("[警告] 账户统计键达到上限 %d，已暂停统计新账户名（可能是随机用户名扫描）"
                             % MAX_ACCOUNT_KEYS)
                return
            dq = self.fails_by_user[key]
            dq.append((when, ip))
            while dq and (when - dq[0][0]).total_seconds() > window:
                dq.popleft()
            if len(dq) < attempts:
                return
            batch = list(dq)
            dq.clear()

        if not self._accounts_loaded:
            self.refresh_local_accounts()
        # 只有真实存在的本机账户，或同一来源反复尝试的账户，才值得把
        # 一批来源地址全部封掉；否则互联网上扫 administrator 的随机
        # 单次尝试会让封锁名单无限膨胀。
        per_source = {}
        for _ts, src in batch:
            if src:
                per_source[src] = per_source.get(src, 0) + 1
        max_share = max(per_source.values()) if per_source else 0
        if key not in self.local_accounts and max_share < 2:
            with self._state_lock:
                if key in self.fails_by_user and not self.fails_by_user[key]:
                    self.fails_by_user.pop(key, None)
            return

        # 同一个账户在窗口内被打满：把这一批里出现过的来源地址全部封锁。
        # 无来源（本机/服务重试）的记录不计入 IP 封锁，只保留告警。
        self.refresh_local_ips()
        candidates = []
        for _ts, src in batch:
            if not src or src in ("127.0.0.1", "::1"):
                continue
            if src in self.local_ips or self.is_allowed(src):
                continue
            if src not in candidates:
                candidates.append(src)
        alert = ("账户 %s 在 %d 分钟内失败 %d 次" % (key, window_minutes, len(batch)))
        self.last_account_alert = alert
        if not candidates:
            now = time.time()
            with self._state_lock:
                last = self._account_alerted.get(key, 0)
                if now - last < window:
                    return
                self._account_alerted[key] = now
            self.log("[警告] %s，但均无可用来源 IP（可能为本机凭据、服务或计划任务重试）"
                     % alert)
            return
        expires = None
        minutes = self.auto_expiry_minutes()
        if minutes > 0:
            expires = datetime.now() + timedelta(minutes=minutes)
        note = "%s（涉及 %d 个来源）" % (alert, len(candidates))
        added, skipped = self.block_many([
            {"addr": src, "note": note, "source": "账户保护", "expires": expires}
            for src in candidates
        ])
        if added:
            self.log("[账户保护] %s，已封锁 %d 个来源地址：%s" % (
                alert, len(added), "、".join(x["addr"] for x in added)))

    def on_failed_login(self, ip, when, user="", logon_type="", event_id=None):
        cfg = self.store.section("auto")
        if not cfg.get("enabled"):
            return
        raw_ip = str(ip or "").strip()
        normalized_ip = ""
        if raw_ip and raw_ip != "-":
            try:
                normalized_ip = normalize_ip(raw_ip)
            except ValueError:
                normalized_ip = ""
        # 账户维度先统计：即使 IpAddress 为 "-"，Windows 也会把它计入账户锁定。
        self._track_account_failure(user, when, normalized_ip, cfg)
        if not normalized_ip:
            return
        ip = normalized_ip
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
            if ip not in self.fails and len(self.fails) >= MAX_FAIL_SOURCES:
                self._prune_state()
            if ip not in self.fails and len(self.fails) >= MAX_FAIL_SOURCES:
                return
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
        auto_cfg = self.store.section("auto")
        retain_seconds = max(
            3600,
            _int_value(auto_cfg.get("minutes"), 10, 1, LIMITS["minutes"][1]) * 60 + 60,
            _int_value(auto_cfg.get("account_minutes"), 10, 1,
                       LIMITS["account_minutes"][1]) * 60 + 60,
        )
        with self._state_lock:
            for ip in list(self.fails):
                dq = self.fails[ip]
                while dq:
                    try:
                        age = now - dq[0].timestamp()
                    except (AttributeError, TypeError, ValueError):
                        age = 7200
                    if age <= retain_seconds:
                        break
                    dq.popleft()
                if not dq:
                    self.fails.pop(ip, None)
            for key in list(self.fails_by_user):
                dq = self.fails_by_user[key]
                while dq:
                    try:
                        age = now - dq[0][0].timestamp()
                    except (AttributeError, TypeError, ValueError, IndexError):
                        age = 7200
                    if age <= retain_seconds:
                        break
                    dq.popleft()
                if not dq:
                    self.fails_by_user.pop(key, None)
            for key, alerted in list(self._account_alerted.items()):
                if now - alerted > retain_seconds:
                    self._account_alerted.pop(key, None)
            for ip, alerted in list(self._dos_alerted.items()):
                if now - alerted > 3600:
                    self._dos_alerted.pop(ip, None)

    # ---- 到期清理 ----
    def expire_due(self):
        if not is_admin() or not self.store.load_ok:
            return False
        with self.lock:
            due = []
            for item in self.store.entries("block"):
                exp = self.entry_expiry(item)
                if exp and exp <= datetime.now():
                    due.append(item)
            if not due:
                return False
            try:
                removed = self.store.remove_entries("block", [item["addr"] for item in due])
            except Exception as exc:
                self.log("[错误] 到期解封保存配置失败：%s" % exc)
                return False
            ok, msg = self._commit_firewall_change()
            if not ok:
                try:
                    self.store.add_entries("block", removed)
                except Exception as exc:
                    self.log("[错误] 回滚到期解封配置失败：%s" % exc)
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
        # 配置缺失时马上认领旧规则；先给本机地址刷新留一点时间，避免把
        # 历史内网规则误判成“未知危险地址”而丢掉保护。最多等 5 秒。
        if self.store.config_missing():
            deadline = time.time() + 5.0
            while not self._local_loaded and time.time() < deadline:
                if self.watcher.stop_event.wait(0.1):
                    return
        try:
            self.reconcile()
        except Exception as exc:
            self.log("[错误] 启动防火墙校准失败，将稍后重试：%s" % exc)
        self._last_reconcile = time.time()
        while not self.watcher.stop_event.is_set():
            try:
                if is_admin():
                    self.expire_due()
                self._prune_state()
                if is_admin() and time.time() - self._last_reconcile >= 300:
                    if not self.store.load_ok:
                        self._last_reconcile = time.time()
                    elif self.store.config_missing() and not self.store.scopes("block"):
                        # 运行期间 config.json 被删/损坏时，内存里的空名单不能
                        # 直接当成“用户清空了封锁”，否则定期漂移修复会把仍有
                        # 效的旧规则整组删掉。先走认领流程；认领不成功就跳过。
                        try:
                            self.reconcile()
                        except Exception as exc:
                            self.log("[警告] 配置缺失时恢复防火墙规则失败：%s" % exc)
                        self._last_reconcile = time.time()
                        if self.store.config_missing() and not self.store.scopes("block"):
                            now = time.time()
                            if now - self._last_scope_warn > 300:
                                self._last_scope_warn = now
                                self.log("[警告] 配置文件缺失，已暂停按空名单校准防火墙")
                            self.watcher.stop_event.wait(30)
                            continue
                    else:
                        # 每 5 分钟核对一次实际规则是否与配置一致，只有确认漂移时才重写；
                        # 查询失败按 unknown 处理，不能把“读不到”当成“空名单”。
                        wanted = list(dict.fromkeys(
                            a for a in self.store.scopes("block") if a))
                        state, detail = firewall_scope_state(wanted)
                        if state == "drift":
                            self.log("[信息] 检测到防火墙规则与名单不一致，正在重新校准")
                            ok, msg = self._sync_firewall(force=True)
                            if not ok:
                                self.log("[警告] 定期防火墙校准失败：%s" % msg)
                        elif state == "unknown":
                            now = time.time()
                            if now - self._last_scope_warn > 300:
                                self._last_scope_warn = now
                                self.log("[警告] 无法读取防火墙规则状态，暂不重写：%s" % detail)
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
        if not self.store.load_ok:
            self.log("[错误] 配置未成功加载，已跳过防火墙校准，保留现有规则")
            return
        # 首次运行/配置缺失时，先把本机地址确认清楚：否则历史私有网段
        # 规则会被误判成“危险规则”删除，等于主动卸掉原有保护。
        if self.store.config_missing() and not self.store.entries("block"):
            if not self._local_ips_confirmed:
                self.refresh_local_ips()
            if not self._local_ips_confirmed:
                self.log("[警告] 本机地址尚未确认，配置缺失时暂缓校准防火墙规则")
                return
        rules, meta_error = firewall_rules_metadata()
        if rules is None:
            # 查询失败不等于“没有规则”，绝不能继续用空名单覆盖防火墙。
            self.log("[警告] 无法读取现有防火墙规则，已跳过本次校准：%s" % meta_error)
            return
        detail = {name: info.get("remote", "") for name, info in rules.items()}
        existing = set(rules)
        unreadable = sorted(name for name, remote in detail.items() if not remote)
        # 记住本轮无法读取的规则名，后台重试/周期校准也必须继续保留它们。
        self._preserve_rules = set(unreadable)
        if unreadable:
            # 配置缺失时，读不到远端地址的旧规则可能是唯一保护，整次校准跳过；
            # 配置正常时则继续按配置写入，只把无法识别的旧规则保留下来。
            if self.store.config_missing() and not self.store.entries("block"):
                self.log("[警告] %d 条 IPAutoBlock 规则无法读取远端地址，"
                         "且当前没有可用配置，已跳过本次校准：%s"
                         % (len(unreadable), "、".join(unreadable[:6])))
                return
            self.log("[警告] %d 条 IPAutoBlock 规则无法读取远端地址，"
                     "本次只保留、不删除：%s"
                     % (len(unreadable), "、".join(unreadable[:6])))
        if detail:
            include_block = (self.store.config_missing()
                             and not self.store.entries("block"))
            adopted = self.adopt_legacy_rules(detail, include_block=include_block)
            if adopted is None:
                self.log("[错误] 恢复遗留防火墙规则失败，已跳过旧规则清理，保留现有规则")
                return
            if adopted:
                self.log("[信息] 从防火墙规则恢复 %d 个封锁地址：%s"
                         % (len(adopted), "、".join(adopted[:8]) + ("…" if len(adopted) > 8 else "")))
                self.notify_change()
        elif existing:
            self.log("[警告] 发现 %d 条 IPAutoBlock_ 遗留规则，但读不到远端地址，已原样保留" % len(existing))
        ok, msg = self._sync_firewall(force=True, preserve=unreadable)
        if not ok:
            self.log("[错误] 防火墙规则校准失败：%s" % msg)
            return
        legacy = []
        for name in sorted(existing):
            rule_name = str((rules.get(name) or {}).get("name") or name)
            if not (is_legacy_rule_name(name) or is_legacy_rule_name(rule_name)):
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

    def adopt_legacy_rules(self, detail: dict, include_block: bool = False):
        """防火墙里存在、但配置里没有的旧版/分片规则，批量认领为封锁记录。

        include_block=True 仅用于“全新安装、没有 config.json”的场景：如果
        防火墙里已经有本程序的 Block 分片规则，说明旧配置可能丢失，先把
        地址收回来，避免用默认空名单把现有保护清空。
        """
        if not is_admin():
            return []
        entries = []
        seen = set()
        for name in sorted(detail):
            if not (is_legacy_rule_name(name)
                    or (include_block and str(name).startswith(BLOCK_RULE_PREFIX))):
                continue
            valid, invalid = split_remote_addresses(detail.get(name, ""))
            if invalid:
                self.log("[警告] 遗留规则 %s 的远端地址无法识别（%s），已保留未删除"
                         % (name, "、".join(invalid)))
            for addr in valid:
                if addr in seen:
                    continue
                seen.add(addr)
                if is_full_range(addr):
                    self.log("[警告] 遗留规则包含全地址段 %s，为避免恢复全封锁，未认领" % addr)
                    continue
                unsafe = self._unsafe_block_reason(addr)
                if unsafe:
                    self.log("[警告] 遗留规则中的 %s 未认领：%s" % (addr, unsafe))
                    continue
                if self.is_allowed(addr) or self.is_blocked(addr):
                    continue
                entries.append({
                    "addr": addr,
                    "note": "从防火墙规则恢复",
                    "source": "恢复",
                    "added": now_str("%Y-%m-%d %H:%M:%S"),
                    "expires": None,
                })
        try:
            added = self.store.add_entries("block", entries)
        except Exception as exc:
            self.log("[错误] 恢复遗留防火墙规则时保存配置失败：%s" % exc)
            return None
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
    if rc == 0:
        return True, out
    # 任务不存在在中文/英文系统之外也可能返回其他本地化文本；用查询确认，
    # 只有确认任务确实不存在才算停用成功。
    qrc, _qout = run_hidden(
        [system_exe("schtasks"), "/query", "/tn", task], timeout=30)
    if qrc == 127:
        return False, out
    if qrc != 0:
        return True, out
    return False, out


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
    value = html.unescape(match.group(1)).strip()
    # 老版本创建任务时把路径写成了带双引号的 "C:\...\exe"；比较前必须去掉，
    # 否则每次启动都会误判需要重建计划任务。
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1].strip()
    return value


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
    如果本次创建拿到的是“已存在”的句柄，必须立刻关闭；否则会把句柄留在
    本进程里，后面的等待循环永远看到“还有实例”。
    """
    global _MUTEX_HANDLE, _LOCAL_MUTEX_HANDLE
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
        error = ctypes.get_last_error()
        if handle:
            if error == 183:
                # 这是“已存在”的句柄，不是本进程的所有权；必须关掉。
                kernel32.CloseHandle(handle)
                return None, True
            # 标准用户实例可能只持有 Local 互斥量（Global 创建被拒）；
            # 高权限实例拿到 Global 后必须再检查 Local，否则会双开。
            if _mutex_exists(LOCAL_MUTEX_NAME):
                kernel32.CloseHandle(handle)
                return None, True
            _MUTEX_HANDLE = handle
            return handle, False
        if another_instance_running():
            return None, True
        # 标准用户可能没有创建 Global\ 对象的权限；用 Local\ 互斥量兜底，
        # 至少阻止同一用户会话内的双开。
        ctypes.set_last_error(0)
        local_handle = kernel32.CreateMutexW(None, False, LOCAL_MUTEX_NAME)
        local_error = ctypes.get_last_error()
        if local_handle:
            if local_error == 183:
                kernel32.CloseHandle(local_handle)
                return None, True
            # 与高权限实例的 Global 检查配对：创建 Local 后再看一次 Global，
            # 缩小“两边同时启动、各自只看到自己”的竞态窗口。
            if _mutex_exists(MUTEX_NAME):
                kernel32.CloseHandle(local_handle)
                return None, True
            _LOCAL_MUTEX_HANDLE = local_handle
            return local_handle, False
        return None, another_instance_running()
    except Exception:
        return None, False


_MUTEX_HANDLE = None
_LOCAL_MUTEX_HANDLE = None
LOCAL_MUTEX_NAME = "Local\\IPAutoBlock.SingleInstance"


def release_instance_guard():
    """释放本进程持有的单实例句柄；用于测试和显式重启路径。"""
    global _MUTEX_HANDLE, _LOCAL_MUTEX_HANDLE
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        for handle in (_MUTEX_HANDLE, _LOCAL_MUTEX_HANDLE):
            if handle:
                kernel32.CloseHandle(handle)
    except Exception:
        pass
    _MUTEX_HANDLE = None
    _LOCAL_MUTEX_HANDLE = None


def _mutex_exists(name: str) -> bool:
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenMutexW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.OpenMutexW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        ctypes.set_last_error(0)
        handle = kernel32.OpenMutexW(0x00100000, False, name)
        err = ctypes.get_last_error()
        if handle:
            kernel32.CloseHandle(handle)
            return True
        return err == 5
    except Exception:
        return False


def another_instance_running() -> bool:
    """检测是否已有实例持有互斥量（标准权限也能打开 SYNCHRONIZE）。

    OpenMutex 返回 ERROR_ACCESS_DENIED(5) 说明对象确实存在、只是权限不足，
    同样算"已有实例"；ERROR_FILE_NOT_FOUND(2) 才是真的没有。
    """
    return _mutex_exists(MUTEX_NAME) or _mutex_exists(LOCAL_MUTEX_NAME)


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
