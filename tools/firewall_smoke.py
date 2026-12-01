"""一次性烟雾测试：在真实 Windows 上验证两条合并规则的作用域读写。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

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

print("FIREWALL SMOKE PASS")
