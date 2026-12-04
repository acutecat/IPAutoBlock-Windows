# 分支与发布流程

本项目从 `v1.0.0` 起采用两条长期分支：

| 分支 | 定位 | 允许的操作 |
| --- | --- | --- |
| `dev` | 开发分支，日常改动都先落这里 | 直接提交、频繁推送 |
| `main` | 稳定分支，只放经过验证的代码 | 只接受 `dev` 的 PR；合并即发版 |

## 日常开发

1. 在 `dev` 上修改代码，提交前改 `version.py`（如果需要升版本）。
2. 推送到 `dev`，GitHub Actions 自动运行 `CI`：
   - Windows + PyQt5 环境；
   - 安装 `requirements.txt`；
   - 执行 `tools/ci_runner.py`（功能与回归）和 `tools/performance_test.py`（批量性能、长期状态、日志轮转），全部 PASS 才算通过。
3. 本地至少再跑一遍：

   ```powershell
   python tools\ci_runner.py
   python tools\performance_test.py
   ```

   功能测试默认使用临时配置和模拟防火墙，不应改写本机真实规则。只有专门的人工集成测试才允许接触真实防火墙。

4. CI 通过且本地冒烟无问题后，从 `dev` 向 `main` 开 Pull Request。
5. PR 的 CI 也必须通过，才允许合并到 `main`。

## 稳定分支准入（基础 bug 检查）

合并到 `main` 前，下面这些基础项必须逐项确认：

- [ ] 程序能正常启动，无 Qt / DLL 加载错误；
- [ ] 设置项改动后立即保存，不需要“应用”按钮；
- [ ] 自动封锁按“封锁时长（天）”生成到期时间，旧配置能正确迁移；
- [ ] 手动封锁默认永久，取消永久后能按天封锁；
- [ ] 允许名单、封锁名单、搜索、CSV 导出正常，白名单与网段/范围封锁的冲突有明确提示；
- [ ] 防火墙异步失败可重试并显示状态，退出前最后一批变更已等待同步；
- [ ] 批量导入和批量封锁只进行一次配置保存、一次防火墙同步和一次界面通知；
- [ ] 托盘、关于窗口、版本号显示正常；
- [ ] 配置损坏回退、旧防火墙规则认领正常；
- [ ] 防火墙规则按每 500 个地址分片（`IPAutoBlock_Block_In/Out`、`_2`、`_3`…），新增/解封只改作用域，多余分片被清理，旧单 IP 规则完成清理；
- [ ] `tools/ci_runner.py` 与 `tools/performance_test.py` 全部 PASS。

任何一项不通过，都留在 `dev` 修，不合并到 `main`。

## 发版

- `main` 合并后，`Release` 工作流自动执行：
  1. 再跑一遍完整测试（不通过不构建）；
  2. 检查 `version.py` 对应的 Release 标签尚不存在，防止忘记升版本时覆盖旧产物；
  3. 用 PyInstaller 构建单文件 `IPAutoBlock.exe`；
  4. 上传构建产物；
  5. 以 `version.py` 的版本号创建 GitHub Release，例如 `v1.2.0`；
  6. 把 `IPAutoBlock-v1.2.0.exe` 挂到 Release，并写入源码提交 SHA 和文件 SHA256。
- 版本号只有一个来源：`version.py` 的 `APP_VERSION`。改版本只改这一处。
- 同版本 Release 已存在时发布流程必须失败，不覆盖已经公开的二进制文件；修复后必须提升版本号。
- 仓库设置中应给 `main` 配置分支保护：禁止直接推送、必须通过 PR、必须通过 CI 后才能合并。

## 紧急修复

- 从 `main` 拉 `hotfix/<问题>`，修完先向 `main` 开 PR；
- 合并发版后，再把 `main` 合回 `dev`，避免两条分支漂移。
