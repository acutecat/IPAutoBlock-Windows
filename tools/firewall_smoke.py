"""一次性烟雾测试：在真实 Windows 上验证合并作用域与旧规则迁移。"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["APPDATA"] = tempfile.mkdtemp(prefix="ipab-smoke-")

import core

ips = ["10.11.%d.%d" % (i // 254, i % 254 + 1) for i in range(382)]

ok, msg = core.firewall_set_scope(ips)
print("create/set 382:", ok, msg)
if not ok:
    sys.exit(1)

detail = core.firewall_rules_detail()
for name in core.BLOCK_RULE_NAMES:
    valid, invalid = core.split_remote_addresses(detail.get(name, ""))
    print(name, "valid=", len(valid), "invalid=", invalid)
    if len(valid) != len(ips):
        sys.exit(1)

smaller = ips[:-1]
ok, msg = core.firewall_set_scope(smaller)
print("shrink to 381:", ok, msg)
if not ok:
    sys.exit(1)

detail = core.firewall_rules_detail()
for name in core.BLOCK_RULE_NAMES:
    valid, _ = core.split_remote_addresses(detail.get(name, ""))
    print(name, "after shrink=", len(valid))
    if len(valid) != len(smaller):
        sys.exit(1)

ok, msg = core.firewall_remove_block_rules()
print("remove empty:", ok, msg)
if not ok:
    sys.exit(1)

remaining = set(core.firewall_list_our_rules()) & set(core.BLOCK_RULE_NAMES)
print("remaining merged rules:", remaining)
if remaining:
    sys.exit(1)

legacy_ips = ["10.12.0.1", "10.12.0.2", "10.12.0.3"]
for ip in legacy_ips:
    key = ip.replace(".", "_")
    for suffix, direction in (("In", "in"), ("Out", "out")):
        name = "IPAutoBlock_%s_%s" % (suffix, key)
        rc, out = core.run_hidden([
            core.system_exe("netsh"), "advfirewall", "firewall", "add", "rule",
            "name=" + name, "dir=" + direction, "action=block",
            "remoteip=" + ip, "enable=yes", "profile=any", "protocol=any",
        ])
        if rc != 0:
            print("create legacy failed:", name, out)
            sys.exit(1)

store = core.Store()
mgr = core.Manager(store)
detail = core.firewall_rules_detail()
adopted = mgr.adopt_legacy_rules(detail)
print("adopted:", sorted(adopted))
if sorted(adopted) != legacy_ips:
    sys.exit(1)

ok, msg = mgr._sync_firewall()
print("sync after adopt:", ok, msg)
if not ok:
    sys.exit(1)

mgr._reconcile()
remaining = set(core.firewall_list_our_rules())
merged = remaining & set(core.BLOCK_RULE_NAMES)
legacy_left = sorted(n for n in remaining if core.is_legacy_rule_name(n))
print("after reconcile merged:", sorted(merged))
print("after reconcile legacy left:", legacy_left)
if not merged or legacy_left:
    sys.exit(1)

ok, msg = core.firewall_remove_block_rules()
print("cleanup merged:", ok, msg)
if not ok:
    sys.exit(1)

print("FIREWALL SMOKE PASS")
