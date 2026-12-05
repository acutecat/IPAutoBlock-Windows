"""可重复的性能与长期运行测试；只使用临时配置和模拟防火墙。"""
import atexit
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta

TEST_DIR = tempfile.mkdtemp(prefix="ipab_perf_")
os.environ["APPDATA"] = TEST_DIR
os.environ["IPAB_NO_BACKUP"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import core  # noqa: E402

atexit.register(lambda: shutil.rmtree(TEST_DIR, ignore_errors=True))

sync_calls = []


def slow_scope(addrs):
    sync_calls.append(list(addrs))
    time.sleep(2)
    return True, ""


core.is_admin = lambda: True
core.firewall_set_scope = slow_scope
store = core.Store()
# 性能测试只测“已有配置后批量封锁”的保存/同步开销；先落一份空配置，
# 避免首次运行保护在计时区间里额外做一次恢复/保存。
store.save()
manager = core.Manager(store, async_firewall=True)
real_save = store.save
save_calls = [0]


def counted_save():
    save_calls[0] += 1
    return real_save()


store.save = counted_save
entries = [{"addr": "198.18.%d.%d" % (i // 250, i % 250 + 1),
            "note": "性能测试", "source": "手动", "expires": None}
           for i in range(500)]
started = time.perf_counter()
added, skipped = manager.block_many(entries)
elapsed = time.perf_counter() - started
assert len(added) == 500 and not skipped, (len(added), skipped[:3])
assert save_calls[0] == 1, save_calls
assert elapsed < 1.0, "批量调用耗时 %.3f 秒，仍在阻塞调用方" % elapsed
ok, msg = manager.flush_sync(timeout=8)
assert ok, msg
assert len(sync_calls) == 1 and len(sync_calls[0]) == 500, len(sync_calls)
print("PASS  500 条批量封锁：调用方 %.3f 秒返回，1 次配置保存，1 次后台同步" % elapsed)

# 名单索引：把名单扩到 4000 条，is_blocked / is_allowed 必须是 O(1) 命中，
# 而不是每次遍历整张表（旧实现 4000 条单次约 33 ms，一批 5000 事件要 2.8 分钟）。
with store.lock:
    store.data["block"].extend([
        {"addr": "10.%d.%d.0/24" % (i // 250, i % 250), "note": "索引",
         "source": "手动", "expires": None}
        for i in range(3500)
    ])
    store.data["allow"].append({"addr": "172.16.0.0/12", "note": "索引白名单",
                                "added": core.now_str()})
    started = time.perf_counter()
    store.save()
save_elapsed = time.perf_counter() - started
started = time.perf_counter()
for _ in range(2000):
    assert manager.is_blocked("198.18.1.20")
    assert manager.is_allowed("172.20.0.1")
    assert not manager.is_blocked("203.0.113.250")
index_elapsed = time.perf_counter() - started
assert store.count("block") == 4000, store.count("block")
assert index_elapsed < 0.5, "4000 条名单 2000 次判定耗时 %.3f 秒" % index_elapsed
assert save_elapsed < 1.0, "4000 条名单保存耗时 %.3f 秒" % save_elapsed
print("PASS  4000 条名单：2000 次封锁/允许判定 %.3f 秒，保存 %.3f 秒" % (index_elapsed, save_elapsed))

for index in range(2000):
    ip = "203.0.%d.%d" % (index // 250, index % 250 + 1)
    manager.fails[ip].append(datetime.now() - timedelta(hours=2))
    manager._dos_alerted[ip] = time.time() - 7200
manager._prune_state()
assert not manager.fails and not manager._dos_alerted
print("PASS  4000 项长期统计状态已全部过期清理")

log_path = core.LOG_DIR / "rotation-test.log"
for index in range(40):
    core.append_file_log(log_path, "%03d  %s" % (index, "x" * 80),
                         max_bytes=400, backups=2)
assert log_path.exists() and log_path.with_name(log_path.name + ".1").exists()
print("PASS  日志按大小轮转并保留历史文件")

manager.stop(flush_timeout=2)
print("失败项: 无")
