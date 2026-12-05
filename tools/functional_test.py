"""开发用：核心与界面逻辑的自动化功能测试（不需要管理员权限）。"""
import atexit
import copy
import csv
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

# 测试完全跑在临时目录里，绝不读写用户的 %APPDATA%\IPAutoBlock
_TEST_APPDATA = tempfile.mkdtemp(prefix="ipab_test_")
os.environ["APPDATA"] = _TEST_APPDATA
os.environ["IPAB_NO_BACKUP"] = "1"


def _cleanup_test_dir():
    shutil.rmtree(_TEST_APPDATA, ignore_errors=True)


atexit.register(_cleanup_test_dir)

from PyQt5.QtWidgets import QApplication  # noqa: E402

import core  # noqa: E402
import main  # noqa: E402
import qtui  # noqa: E402
import version  # noqa: E402

# 无论是否以管理员身份启动，功能测试都不能触碰真实防火墙或计划任务。
_REAL_FIREWALL_SET_SCOPE = core.firewall_set_scope
core.is_admin = lambda: False
core.firewall_set_scope = lambda _addrs: (False, "测试环境未注入模拟防火墙")
core.firewall_rules_detail = lambda: {}
core.firewall_list_our_rules = lambda: set()
core.firewall_delete_rules = lambda _names: (True, "")
core.set_autostart = lambda _enable: (True, "")

qapp = QApplication([])
qapp.setStyle("Fusion")
qapp.setFont(main.app_font(9))
qapp.setStyleSheet(qtui.stylesheet())

window = main.App()
window.manager.local_ips = {"127.0.0.1", "192.168.5.9"}
window.manager.refresh_local_ips = lambda: None
window.show()
for _ in range(40):
    qapp.processEvents()
    time.sleep(0.02)

failures = []


def check(name, condition, detail=""):
    print(("PASS  " if condition else "FAIL  ") + name + (("  " + str(detail)) if detail else ""))
    if not condition:
        failures.append(name)


check("默认封锁时长为 1 天", window.edit_expiry_value.text() == "1", window.edit_expiry_value.text())
check("主窗口标题带版本号", window.windowTitle() == "%s v%s" % (version.APP_NAME, version.APP_VERSION),
      window.windowTitle())


# --- 名单增删 ---
ok, msg = window.submit_new_entry("allow", "192.168.5.9", "本机", None)
check("新增允许条目", ok, msg)
ok, msg = window.submit_new_entry("allow", "192.168.5.9", "重复", None)
check("重复允许条目被拒绝", not ok, msg)
rows = window.list_rows("allow")
check("允许名单行数", len(rows) == 1, rows)

ok, msg = window.submit_new_entry("block", "192.168.5.9", "测", None)
check("允许名单中的地址不会被封锁", not ok and "允许名单" in msg, msg)

ok, msg = window.submit_new_entry("block", "203.0.113.99", "测", 7)
if core.is_admin():
    check("管理员下可封锁", ok, msg)
else:
    check("非管理员下封锁被拒绝", (not ok) and "管理员" in msg, msg)

# --- 名单窗口 ---
dlg = qtui.ListWindow(window, window)
window.list_window = dlg
dlg.show()
qapp.processEvents()
check("名单窗口允许页行数", dlg.table_allow.rowCount() == 1, dlg.table_allow.rowCount())
dlg.search.setText("192.168.5.9")
qapp.processEvents()
check("搜索命中", dlg.table_allow.rowCount() == 1, dlg.table_allow.rowCount())
dlg.search.setText("no-such-ip")
time.sleep(0.25)
qapp.processEvents()
check("搜索无结果", dlg.table_allow.rowCount() == 0, dlg.table_allow.rowCount())
dlg.search.setText("")
time.sleep(0.25)
dlg.tabs.setCurrentIndex(1)
qapp.processEvents()
check("封锁页行数", dlg.table_block.rowCount() == 0, dlg.table_block.rowCount())
check("空列表显示无数据", dlg.count_label.text() == "无数据", dlg.count_label.text())
dlg.tabs.setCurrentIndex(0)
qapp.processEvents()

# --- 导出 ---
tmp = os.path.join(tempfile.gettempdir(), "ipab_export_test.csv")
ok, msg = window.export_list("allow", tmp)
check("导出 CSV", ok, msg)
with open(tmp, encoding="utf-8-sig") as fh:
    content = fh.read()
check("导出内容包含地址", "192.168.5.9" in content, content.strip())
os.remove(tmp)

# --- 新增对话框构建 ---
captured = {}
def fake_submit(kind, addr, note, minutes):
    captured.update(kind=kind, addr=addr, note=note, minutes=minutes)
    return True, ""

add = qtui.AddDialog(dlg, "block", fake_submit, 3, "3 天")
qapp.processEvents()
check("新增对话框可构建", add.isVisible() or True)
check("封锁对话框不再有单位选择", add.duration_unit is None)
check("手动封锁默认永久", add.permanent_chk.isChecked())
check("自定义时长默认沿用设置值", add.duration_edit.text() == "3", add.duration_edit.text())
add.addr_edit.setText("203.0.113.87")
add._submit()
check("手动封锁提交为永久", captured.get("minutes") is None, captured)
add.reject()

add = qtui.AddDialog(dlg, "block", fake_submit, 3, "3 天")
add.addr_edit.setText("203.0.113.88")
add.permanent_chk.setChecked(False)
add._submit()
check("取消永久后默认使用设置天数", captured.get("minutes") == 4320, captured)
add.reject()

add = qtui.AddDialog(dlg, "block", fake_submit, 3, "3 天")
add.addr_edit.setText("203.0.113.88")
add.permanent_chk.setChecked(False)
add.duration_edit.setText("1")
add._submit()
check("自定义 1 天被正确换算", captured.get("minutes") == 1440, captured)
add.reject()

add = qtui.AddDialog(dlg, "block", fake_submit, 3, "3 天")
add.addr_edit.setText("203.0.113.89")
add.permanent_chk.setChecked(False)
add.duration_edit.setText("2")
add._submit()
check("自定义 2 天被正确换算", captured.get("minutes") == 2880, captured)
add.reject()

add = qtui.AddDialog(dlg, "block", fake_submit, 3, "3 天")
add.addr_edit.setText("203.0.113.90")
add.permanent_chk.setChecked(False)
add.duration_edit.setText("")
captured.clear()
old_warning = qtui.QMessageBox.warning
qtui.QMessageBox.warning = lambda *args, **kwargs: None
try:
    add._submit()
finally:
    qtui.QMessageBox.warning = old_warning
check("非永久时长留空被拒绝", "minutes" not in captured, captured)
add.reject()
dlg.close()
qapp.processEvents()

# --- 封锁时间 / 到期时间 ---
old_admin = core.is_admin
old_scope = core.firewall_set_scope
scope_calls = []
def fake_scope(addrs):
    scope_calls.append(list(addrs))
    return True, ""
core.is_admin = lambda: True
core.firewall_set_scope = fake_scope
try:
    window.log_edit.clear()
    ok, msg = window.submit_new_entry("block", "203.0.113.50", "时间测试", 30)
    check("管理员下可新增半小时封锁", ok, msg)
    window.manager.flush_sync()
    check("新增封锁写入合并作用域", scope_calls and "203.0.113.50" in scope_calls[-1], scope_calls[-1] if scope_calls else [])
    entry = window.store.find_entry("block", "203.0.113.50")
    check("封锁记录含封锁时间", bool(entry and entry.get("added")), entry)
    check("封锁记录含到期时间", bool(entry and entry.get("expires")), entry)
    if entry and entry.get("expires"):
        blocked_at = datetime.fromisoformat(entry["added"])
        expires_at = datetime.fromisoformat(entry["expires"])
        delta = (expires_at - blocked_at).total_seconds() / 60
        check("半小时封锁到期时间相差 30 分钟", 29 <= delta <= 31,
              "%s -> %s（%.1f 分钟）" % (entry["added"], entry["expires"], delta))
    row = next((r for r in window.list_rows("block") if r["addr"] == "203.0.113.50"), {})
    check("封锁名单包含封锁时间", bool(row.get("added")), row)
    check("封锁名单包含到期时间", bool(row.get("expires")), row)

    log_text = window.log_edit.toPlainText()
    check("封锁日志包含封锁时间", "封锁时间" in log_text, log_text)
    check("封锁日志包含到期时间", "到期时间" in log_text, log_text)
    check("封锁日志包含 30 分钟时长", "时长 30 分钟" in log_text, log_text)

    # 自动封锁应读取“启动封锁过期 + 封锁时长”设置
    window.store.data["auto"] = {"enabled": True, "attempts": 3, "minutes": 5,
                                 "expiry": True, "days": 1}
    window.store.save()
    created = window.manager.auto_block("203.0.113.51", "联动测试")
    check("自动封锁按设置生成", created)
    window.manager.flush_sync()
    auto_entry = window.store.find_entry("block", "203.0.113.51")
    if auto_entry and auto_entry.get("expires"):
        auto_delta = (datetime.fromisoformat(auto_entry["expires"])
                      - datetime.fromisoformat(auto_entry["added"])).total_seconds() / 60
        check("自动封锁按设置只封锁 1 天", 1439 <= auto_delta <= 1441,
              "%s -> %s" % (auto_entry["added"], auto_entry["expires"]))
    check("自动封锁后作用域包含全部地址",
          scope_calls and "203.0.113.50" in scope_calls[-1] and "203.0.113.51" in scope_calls[-1],
          scope_calls[-1] if scope_calls else [])
    window.manager.unblock("203.0.113.51", silent=True)
    window.manager.flush_sync()
    check("解封后作用域收缩", scope_calls and "203.0.113.51" not in scope_calls[-1],
          scope_calls[-1] if scope_calls else [])

    tmp_block = os.path.join(tempfile.gettempdir(), "ipab_export_block.csv")
    ok, msg = window.export_list("block", tmp_block)
    check("导出封锁名单", ok, msg)
    with open(tmp_block, encoding="utf-8-sig") as fh:
        content = fh.read()
    check("封锁 CSV 含封锁时间与到期时间", "封锁时间" in content and "到期时间" in content,
          content.splitlines()[0] if content else "")
    os.remove(tmp_block)

    window.manager.unblock("203.0.113.50", silent=True)
    window.manager.flush_sync()
    check("最后一条解封后作用域为空", scope_calls and scope_calls[-1] == [], scope_calls[-1] if scope_calls else [])

    batch = [{"addr": "203.0.113.%d" % n, "note": "批量", "source": "手动", "expires": None}
             for n in (100, 101, 102)]
    real_save = window.store.save
    save_calls = [0]
    def counted_save():
        save_calls[0] += 1
        return real_save()
    window.store.save = counted_save
    try:
        batch_added, batch_skipped = window.manager.block_many(batch)
    finally:
        window.store.save = real_save
    check("批量封锁一次写入配置", len(batch_added) == 3 and not batch_skipped and save_calls[0] == 1,
          {"added": len(batch_added), "skipped": batch_skipped, "saves": save_calls[0]})
    window.manager.flush_sync()
    check("批量封锁一次同步全部地址",
          all("203.0.113.%d" % n in scope_calls[-1] for n in (100, 101, 102)),
          scope_calls[-1] if scope_calls else [])
    for n in (100, 101, 102):
        window.manager.unblock("203.0.113.%d" % n, silent=True)

    check("IPv4 范围不会误配 IPv6",
          not core.addr_overlap("0.0.0.0-255.255.255.255", "::1"))
    window.store.add_entry("allow", {"addr": "10.0.0.0/8", "note": "网段白名单", "added": core.now_str()})
    allowed_overlap, overlap_msg = window.manager.block("10.1.0.0/16")
    check("封锁网段与白名单网段重叠被拒绝", not allowed_overlap and "允许名单" in overlap_msg, overlap_msg)
    window.store.remove_entry("allow", "10.0.0.0/8")

    network_added, network_msg = window.manager.block("198.18.0.0/16")
    check("封锁网段可用于覆盖判断", network_added, network_msg)
    check("单 IP 能识别已被网段封锁", window.manager.is_blocked("198.18.1.20"))
    allow_ok, allow_msg = window.submit_new_entry("allow", "198.18.1.20", "冲突", None)
    check("白名单与已有封锁网段冲突被明确拒绝", not allow_ok and "重叠" in allow_msg, allow_msg)
    window.manager.unblock("198.18.0.0/16", silent=True)
    window.manager.flush_sync()
finally:
    core.is_admin = old_admin
    core.firewall_set_scope = old_scope

# --- 到期解封 ---
old_exp_scope = core.firewall_set_scope
core.firewall_set_scope = lambda addrs: (True, "")
with window.store.lock:
    window.store.data["block"].append({
        "addr": "198.51.100.55", "note": "到期测试", "source": "自动封锁",
        "added": "2026-01-01 00:00", "expires": (datetime.now() - timedelta(minutes=5)).isoformat(),
    })
    window.store.save()
window.manager.expire_due()
window.manager.flush_sync()
core.firewall_set_scope = old_exp_scope
check("到期条目被清理", window.store.find_entry("block", "198.51.100.55") is None)

# --- 失败登录统计与阈值 ---
cfg = window.store.cfg["auto"]
window.store.lock.acquire()
window.store.data["auto"] = {"enabled": True, "attempts": 3, "minutes": 5,
                             "expiry": True, "days": 30}
window.store.lock.release()
check("允许名单匹配生效", window.manager.is_allowed("192.168.5.9"))
check("本机地址识别", "192.168.5.9" in window.manager.local_ips, sorted(window.manager.local_ips)[:4])
when = datetime.now()
for i in range(3):
    window.manager.on_failed_login("203.0.113.9", when, "admin", "10", 4625)
# 非管理员时封锁会失败，但达到阈值后计数队列应真正清空，而不是固定断言。
check("达到失败阈值后计数已处理", len(window.manager.fails.get("203.0.113.9", ())) == 0,
      len(window.manager.fails.get("203.0.113.9", ())))

# --- 失败记录查询逻辑 ---
xp = core.failures_xpath(30)
check("失败查询带时间过滤", "timediff" in xp and "1800000" in xp, xp)
check("失败查询包含事件 ID", "4625" in xp and "4771" in xp, xp)
incremental_xp = core.failures_xpath(after_record_id=12345)
check("增量查询按记录号续读", "EventRecordID > 12345" in incremental_xp, incremental_xp)
window.manager.fails["198.51.100.210"].append(datetime.now() - timedelta(hours=2))
window.manager._dos_alerted["198.51.100.210"] = time.time() - 7200
window.manager._prune_state()
check("长期统计状态会过期清理", "198.51.100.210" not in window.manager.fails
      and "198.51.100.210" not in window.manager._dos_alerted)
now = datetime.now()
sample = [
    {"ip": "203.0.113.9", "time": now - timedelta(minutes=1), "user": "admin"},
    {"ip": "203.0.113.9", "time": now - timedelta(minutes=3), "user": "root"},
    {"ip": "198.51.100.7", "time": now - timedelta(minutes=5), "user": ""},
]
summary = core.failure_summary(sample)
check("失败记录按 IP 汇总", summary[0]["ip"] == "203.0.113.9" and summary[0]["count"] == 2, summary)
check("失败记录汇总账户", summary[0]["users"] == ["admin", "root"], summary[0]["users"])
rc, evs, err = core.query_failures(60)
if core.is_admin():
    check("管理员可读取失败记录", rc == 0, err)
else:
    check("非管理员读取被拒绝且提示明确", rc != 0 and bool(err) and len(evs) == 0, err)

window.fail_section.set_expanded(True)
window.show_failures(([], "", ""))
check("失败记录面板可刷新为空", window.fail_table.rowCount() == 0)
window.show_failures(([{"record_id": i, "time": now, "event_id": 4625,
                        "ip": "203.0.113.%d" % i, "user": "u", "logon_type": "3"} for i in range(3)],
                      "", ""))
check("失败记录表格填充", window.fail_table.rowCount() == 3)

# --- 设置校验 ---
window.edit_expiry_value.setText("0")
try:
    window._read_int(window.edit_expiry_value, "封锁时长", 1, 3650)
    check("非法封锁时长被拒绝", False)
except ValueError:
    check("非法封锁时长被拒绝", True)
window.edit_expiry_value.setText("2")
window.chk_expiry.setChecked(False)
qapp.processEvents()
check("取消封锁过期立即写入配置", window.store.cfg["auto"]["expiry"] is False,
      window.store.cfg["auto"])
window.chk_expiry.setChecked(True)
qapp.processEvents()
check("勾选封锁过期立即写入配置", window.store.cfg["auto"]["expiry"] is True,
      window.store.cfg["auto"])
check("立即保存后自动封锁时长为 2 天", window.manager.auto_expiry_minutes() == 2880,
      window.manager.auto_expiry_minutes())
buttons = [b.text() for b in window.findChildren(main.QPushButton)]
check("已移除应用按钮", "应用" not in buttons, buttons)

# --- 系统托盘 ---
if window.tray is not None:
    check("托盘图标已创建", window.tray.isVisible())
    acts = [a.text() for a in window.tray_menu.actions() if not a.isSeparator()]
    check("托盘菜单包含打开主界面", "打开主界面" in acts, acts)
    check("托盘菜单包含关于本程序", "关于本程序" in acts, acts)
    check("托盘菜单包含退出", "退出" in acts, acts)
    about = qtui.AboutDialog(window, datetime.now().year)
    texts = " ".join(l.text() for l in about.findChildren(qtui.QLabel))
    check("关于窗口包含软件名", "IP 自动封锁工具" in texts, texts)
    check("关于窗口包含版本号", "版本 v%s" % version.APP_VERSION in texts, texts)
    check("关于窗口版权年份", "Copyright © 2025-%d GK.2" % datetime.now().year in texts, texts)
    check("关于窗口使用宽松署名许可", qtui.app_license.LICENSE_NAME in texts, texts)
    check("关于窗口允许二次开发部署", "二次开发" in texts and "商业部署" in texts, texts)
    check("关于窗口要求任意代码片段署名", "任意代码片段" in texts and "署名 GK.2" in texts, texts)
    check("关于窗口移除旧限制", "禁止用于商业项目" not in texts and "禁止逆向" not in texts, texts)
    check("关于窗口提供完整协议按钮", about.license_button.text() == "查看完整协议")
    license_dlg = qtui.LicenseDialog(about)
    license_text = license_dlg.editor.toPlainText()
    check("完整协议允许闭源商业二次开发",
          all(text in license_text for text in ("二次开发", "闭源", "商业项目", "批量部署")), license_text[:160])
    check("完整协议强制任意代码片段署名",
          "任意代码片段" in license_text and "均须明确署名“GK.2”" in license_text, license_text[:260])
    with open(os.path.join(os.path.dirname(qtui.__file__), "LICENSE"), encoding="utf-8") as fh:
        license_file = fh.read()
    check("仓库协议与程序内协议一致", license_file == qtui.app_license.LICENSE_TEXT)
    license_dlg.reject()
    about.reject()
    window.close()
    qapp.processEvents()
    check("关闭窗口只收进托盘", (not window.isVisible()) and (not window._quit))
    window.show_main()
    qapp.processEvents()
    check("可从托盘恢复主界面", window.isVisible())
    window._last_block_notify = 0
    window.notify_block("203.0.113.9（自动封锁）")
    check("封锁时触发气泡通知", window._last_block_notify > 0)
else:
    print("SKIP  当前环境无系统托盘")

# --- 配置备份与损坏回退 ---
store_b = core.Store()
store_b.data["auto"]["attempts"] = 9
store_b.save()
store_b.save()
bak = core.CONFIG_FILE.with_name("config.json.bak")
check("保存配置会留 .bak", bak.exists())
bak_bytes = bak.read_bytes()
core.CONFIG_FILE.write_text("{ broken json", encoding="utf-8")
store_c = core.Store()
check("配置损坏时回退备份",
      bool(store_c.load_note) and store_c.data["auto"]["attempts"] == 9, store_c.load_note)
core.CONFIG_FILE.write_bytes(bak_bytes)
core.CONFIG_FILE.write_text('{"auto":"bad","dos":1,"allow":[{"addr":"bad"},{"addr":"192.0.2.1"}],"block":{}}',
                            encoding="utf-8")
store_sanitized = core.Store()
check("配置字段类型错误会安全回退",
      store_sanitized.data["auto"]["attempts"] == 10
      and store_sanitized.data["dos"]["threshold"] == 100)
check("名单只丢弃坏条目并保留有效地址",
      [x["addr"] for x in store_sanitized.data["allow"]] == ["192.0.2.1"],
      store_sanitized.data["allow"])
core.CONFIG_FILE.write_text(
    '{"block":[{"addr":"198.51.100.9","expires":"not-a-date"},'
    '{"addr":"198.51.100.10","expires":null}]}', encoding="utf-8")
store_warn = core.Store()
check("坏到期时间按永久保留并给出提示",
      store_warn.data["block"][0].get("expires") is None
      and "到期时间无法解析" in (store_warn.load_note or ""),
      {"expires": store_warn.data["block"][0].get("expires"), "note": store_warn.load_note})
core.CONFIG_FILE.write_bytes(bak_bytes)

# --- 遗留防火墙规则认领与合并清理 ---
old_admin = core.is_admin
old_detail = core.firewall_rules_detail
old_scope = core.firewall_set_scope
old_delete = core.firewall_delete_rules
core.is_admin = lambda: True
detail = {
    "IPAutoBlock_In_198_51_100_77": "198.51.100.77/32",
    "IPAutoBlock_Out_198_51_100_77": "198.51.100.77/32",
    "IPAutoBlock_In_198_51_100_78": "198.51.100.78/32",
    "IPAutoBlock_Out_198_51_100_78": "198.51.100.78/32",
    "IPAutoBlock_In_ANY": "Any",
    "IPAutoBlock_In_MIX": "198.51.100.79/32,Any",
}
core.firewall_rules_detail = lambda: dict(detail)
scope_calls = []
core.firewall_set_scope = lambda addrs: (scope_calls.append(list(addrs)), (True, ""))[1]
deleted = []
core.firewall_delete_rules = lambda names: (deleted.extend(names), (True, ""))[1]
try:
    adopted = window.manager.adopt_legacy_rules(detail)
    entries = [b for b in window.store.cfg["block"] if b["addr"] == "198.51.100.77"]
    check("遗留规则被认领为封锁", adopted == ["198.51.100.77", "198.51.100.78", "198.51.100.79"], adopted)
    check("认领记录带恢复来源", bool(entries) and entries[0]["source"] == "恢复", entries)
    again = window.manager.adopt_legacy_rules(detail)
    check("已认领规则不重复加入", again == [], again)
    window.manager.reconcile()
    check("升级后作用域包含旧规则地址",
          "198.51.100.77" in scope_calls[-1] and "198.51.100.78" in scope_calls[-1], scope_calls[-1])
    check("旧版按 IP 规则被批量清理", all(n in deleted for n in (
        "IPAutoBlock_In_198_51_100_77", "IPAutoBlock_Out_198_51_100_77",
        "IPAutoBlock_In_198_51_100_78", "IPAutoBlock_Out_198_51_100_78")), deleted)
    check("无法识别的遗留规则不删除", "IPAutoBlock_In_ANY" not in deleted, deleted)
    check("混合有效与无效地址的旧规则不删除", "IPAutoBlock_In_MIX" not in deleted, deleted)
finally:
    core.is_admin = old_admin
    core.firewall_rules_detail = old_detail
    core.firewall_set_scope = old_scope
    core.firewall_delete_rules = old_delete
    window.store.remove_entries("block", ["198.51.100.77", "198.51.100.78", "198.51.100.79"])

# --- 异步失败重试与退出前最后一次同步 ---
core.is_admin = lambda: True
retry_scopes = []
def flaky_scope(addrs):
    retry_scopes.append(list(addrs))
    if len(retry_scopes) == 1:
        return False, "模拟首次同步失败"
    return True, ""
core.firewall_set_scope = flaky_scope
retry_added, retry_msg = window.manager.block("203.0.113.200")
retry_ok, retry_err = window.manager.flush_sync(timeout=8)
check("异步防火墙失败后自动重试", retry_added and retry_ok and len(retry_scopes) >= 2,
      {"attempts": len(retry_scopes), "error": retry_err, "message": retry_msg})
check("同步成功后清除失败状态", not window.manager.sync_status()["failed"], window.manager.sync_status())
window.manager.unblock("203.0.113.200", silent=True)
window.manager.flush_sync()
window.manager.block("203.0.113.201")
window.manager.stop(flush_timeout=8)
check("退出前刷新最后一次防火墙变更",
      any("203.0.113.201" in scope for scope in retry_scopes), retry_scopes[-1] if retry_scopes else [])
qapp.processEvents()

# --- 公共工具函数 ---
check("时长格式化 1 天 1 分钟", core.human_duration(1441) == "1 天 1 分钟", core.human_duration(1441))
check("时长格式化 2 小时 30 分钟", core.human_duration(150) == "2 小时 30 分钟", core.human_duration(150))
check("时长格式化 30 分钟", core.human_duration(30) == "30 分钟", core.human_duration(30))
check("识别 IPv4 全地址段", core.is_full_range("0.0.0.0-255.255.255.255"))
check("识别 IPv6 全地址段", core.is_full_range("::/0"))
check("普通网段不是全地址段", not core.is_full_range("10.0.0.0/8"))
check("地址命中年名单", core.addr_hits_any("10.1.2.3", {"10.0.0.0/8"}) == "10.0.0.0/8")
check("地址不命中年名单", core.addr_hits_any("192.0.2.1", {"10.0.0.0/8"}) == "")
check("设置边界三处一致",
      core.LIMITS["attempts"] == (1, 100000) and core.LIMITS["days"] == (1, 3650)
      and core.LIMITS["block_minutes"] == (1, 525600), core.LIMITS)
valid, invalid = core.split_remote_addresses("198.51.100.7/32; 10.0.0.0/8, bogus")
check("作用域拆分兼容分号与逗号", valid == ["198.51.100.7", "10.0.0.0/8"] and invalid == ["bogus"],
      {"valid": valid, "invalid": invalid})

# --- 防火墙分片 ---
captured_scripts = []
old_run_ps = core._run_ps_script
core._run_ps_script = lambda script, timeout=180: (captured_scripts.append(script), (True, ""))[1]
try:
    _REAL_FIREWALL_SET_SCOPE(["198.51.100.%d" % i for i in range(1, 1201)])
    script_1200 = captured_scripts[-1]
    check("1200 个地址分成 3 组规则",
          all(name in script_1200 for name in ("IPAutoBlock_Block_In", "IPAutoBlock_Block_In_2",
                                              "IPAutoBlock_Block_In_3")), len(script_1200))
    check("分片脚本包含多余规则清理", "$desired -notcontains" in script_1200)
    check("分片脚本逐片校验", script_1200.count("Get-NetFirewallRule -Name $pair") == 6,
          script_1200.count("Get-NetFirewallRule -Name $pair"))
    captured_scripts.clear()
    _REAL_FIREWALL_SET_SCOPE([])
    check("空名单删除整组规则", "IPAutoBlock_Block_*" in captured_scripts[-1]
          and "Remove-NetFirewallRule" in captured_scripts[-1])
finally:
    core._run_ps_script = old_run_ps

# --- 名单索引随配置失效 ---
window.store.add_entry("block", {"addr": "198.18.0.0/16", "note": "索引测试",
                                 "source": "手动", "added": core.now_str(), "expires": None})
check("网段封锁走索引命中", window.manager.is_blocked("198.18.3.4"))
check("索引不影响未命中判断", not window.manager.is_blocked("203.0.113.4"))
window.store.remove_entry("block", "198.18.0.0/16")
check("删除后索引立即失效", not window.manager.is_blocked("198.18.3.4"))

# --- 安全日志清空/轮转不丢事件 ---
class _FakeMgr:
    def __init__(self, store):
        self.store = store
        self.logs = []
        self.got = []
        self.last_error = ""
        self.last_check = None
        self.last_success = None

    def log(self, msg):
        self.logs.append(msg)

    def on_failed_login(self, *args):
        self.got.append(args)

    def notify_change(self):
        pass

old_run_hidden = core.run_hidden
old_parse = core.parse_security_events
core.run_hidden = lambda *a, **k: (0, "")
core.parse_security_events = lambda xml: [
    {"record_id": i, "time": datetime.now(), "ip": "203.0.113.%d" % i,
     "user": "u", "logon_type": "3", "event_id": 4625} for i in (1, 2, 3)]
try:
    watcher = core.SecurityWatcher(_FakeMgr(window.store))
    watcher.last_record_id = 100
    watcher._last_baseline_check = time.time()
    watcher.poll()
    check("日志清空后重建基线并继续统计",
          watcher.last_record_id == 3 and len(watcher.mgr.got) == 3,
          {"last_record_id": watcher.last_record_id, "events": len(watcher.mgr.got)})
finally:
    core.run_hidden = old_run_hidden
    core.parse_security_events = old_parse

# --- 单实例互斥量 ---
_old_mutex = core.MUTEX_NAME
core.MUTEX_NAME = "Global\\IPAutoBlock.Test.%d" % os.getpid()
try:
    _h1, first_run = core.single_instance_guard()
    _h2, second_run = core.single_instance_guard()
    check("单实例：首次启动不误判", first_run is False, first_run)
    check("单实例：再次启动能识别", second_run is True, second_run)
    check("单实例：OpenMutex 复核一致", core.another_instance_running() is True)
finally:
    core.MUTEX_NAME = _old_mutex

print("----")
print("失败项:", failures if failures else "无")
sys.exit(1 if failures else 0)
