"""IP 自动封锁 —— 主程序（Qt 界面 + 后台防护引擎）"""
from __future__ import annotations

import csv
import ctypes
import os
import queue
import sys
import threading
import time
from datetime import datetime, timedelta

from PyQt5.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt5.QtGui import QFont, QIcon, QIntValidator, QGuiApplication
from PyQt5.QtWidgets import (QAbstractItemView, QAction, QApplication, QCheckBox, QComboBox,
                             QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel,
                             QLineEdit, QMainWindow, QMenu, QMessageBox, QPlainTextEdit,
                             QPushButton, QScrollArea, QSystemTrayIcon, QTableWidgetItem,
                             QToolButton, QVBoxLayout, QWidget)

import core
import qtui
import version
from qtui import (BLUE, CheckBox, PAGE, WHITE, Section, app_font, make_shield_pixmap)


class Bridge(QObject):
    log = pyqtSignal(str)
    changed = pyqtSignal()
    failures = pyqtSignal(object)
    ifaces = pyqtSignal(object)
    autostart = pyqtSignal(object)


class App(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("%s v%s" % (version.APP_NAME, version.APP_VERSION))
        # 初始尺寸要适配小屏 / 远程桌面（例如 1280x720 工作区只有 672 高），
        # 否则底部的状态栏和按钮会跑到屏幕外面。
        screen = QApplication.primaryScreen().availableGeometry()
        self.setMinimumSize(900, 600)
        width = min(1040, max(900, screen.width() - 40))
        height = min(900, max(600, screen.height() - 40))
        self.resize(width, height)
        self.move(screen.center().x() - self.width() // 2,
                  max(screen.top(), screen.center().y() - self.height() // 2))
        self.setFont(app_font(9))

        icon_path = core.resource_path("app_icon.png")
        if os.path.exists(icon_path):
            self.setWindowIcon(qtui.app_icon())

        self.store = core.Store()
        self.bridge = Bridge()
        self.bridge.log.connect(self.append_log)
        self.bridge.changed.connect(self.on_manager_change)
        self.bridge.failures.connect(self.show_failures)
        self.bridge.ifaces.connect(self.set_ifaces)
        self.bridge.autostart.connect(self.autostart_result)
        self.manager = core.Manager(self.store, log_cb=self.bridge.log.emit,
                                    async_firewall=True)
        self.manager.set_change_callback(lambda: self.bridge.changed.emit())
        self.list_window = None
        self.fail_events = []
        self._evtx_path = ""
        self._closing = False
        self._quit = False
        self._loading = False
        self._settings_error = ""
        self._list_refresh_pending = False
        self._fail_query_seq = 0
        self._fail_query_running = False
        self._fail_query_pending = False
        self._autostart_busy = False
        self._iface_seq = 0
        self.tray = None
        self._tray_tip_shown = False
        self._last_block_notify = 0.0
        self._last_sync_warn = 0.0
        self._log_queue = queue.Queue()
        self._log_thread = threading.Thread(target=self._log_writer, daemon=True,
                                            name="UiLogWriter")
        self._log_thread.start()

        self._build_ui()
        self.load_vars()
        self.sync_states()
        self._setup_autosave()
        if not core.is_admin():
            # 标准用户只能查看：设置控件禁用，避免改了界面却保存失败。
            for widget in self._settings_controls:
                widget.setEnabled(False)
        self.setup_tray()

        self.status_timer = QTimer(self)
        self.status_timer.timeout.connect(self.update_status)
        self.status_timer.start(1000)
        QTimer.singleShot(250, self.start_engine)

    # ------------------------------------------------------------ 界面
    def _build_ui(self):
        central = QWidget()
        central.setObjectName("page")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(30, 18, 30, 24)
        root.setSpacing(12)

        root.addWidget(self._build_header())

        self.card = QFrame()
        self.card.setObjectName("card")
        card_layout = QVBoxLayout(self.card)
        card_layout.setContentsMargins(0, 0, 0, 0)
        card_layout.setSpacing(0)

        if not core.is_admin():
            card_layout.addWidget(self._build_banner())

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        content = QWidget()
        content.setObjectName("content")
        body = QVBoxLayout(content)
        body.setContentsMargins(30, 16, 30, 18)
        body.setSpacing(10)
        self._build_auto_section(body)
        self._build_fail_section(body)
        self._build_dos_section(body)
        self._build_log_section(body)
        body.addStretch(1)
        scroll.setWidget(content)
        scroll.viewport().setObjectName("scrollViewport")
        card_layout.addWidget(scroll, 1)

        card_layout.addWidget(self._build_footer())
        root.addWidget(self.card, 1)
        self._settings_controls = [
            self.chk_auto, self.edit_attempts, self.edit_minutes,
            self.chk_account, self.edit_account_attempts, self.edit_account_minutes,
            self.chk_expiry, self.edit_expiry_value,
            self.chk_dos, self.combo_iface, self.edit_threshold, self.edit_dos_minutes,
            self.chk_autostart,
        ]

    def _build_header(self) -> QWidget:
        header = QWidget()
        layout = QHBoxLayout(header)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        shield = QLabel()
        shield.setPixmap(make_shield_pixmap(30))
        shield.setFixedSize(30, 30)
        layout.addWidget(shield)

        titles = QVBoxLayout()
        titles.setSpacing(1)
        title = QLabel("IP 自动封锁")
        title.setObjectName("appTitle")
        subtitle = QLabel("监视 Windows 登录失败事件，自动封锁来源 IP 地址")
        subtitle.setObjectName("muted")
        subtitle.setFont(app_font(8.5))
        titles.addWidget(title)
        titles.addWidget(subtitle)
        layout.addLayout(titles)
        layout.addStretch(1)

        self.role_label = QLabel("管理员" if core.is_admin() else "标准用户")
        self.role_label.setObjectName("subtle")
        layout.addWidget(self.role_label, 0, Qt.AlignBottom)
        return header

    def _build_banner(self) -> QWidget:
        banner = QFrame()
        banner.setObjectName("banner")
        layout = QHBoxLayout(banner)
        layout.setContentsMargins(24, 8, 20, 8)
        label = QLabel("当前未以管理员身份运行：无法读取安全日志，也无法修改防火墙规则。")
        label.setObjectName("banner")
        layout.addWidget(label)
        layout.addStretch(1)
        button = QPushButton("以管理员身份重新启动")
        button.setObjectName("primary")
        button.clicked.connect(self.relaunch_admin)
        layout.addWidget(button)
        return banner

    # ---- 自动封锁 ----
    def _build_auto_section(self, parent):
        section = Section("自动封锁", expanded=True)
        self.auto_section = section
        body = section.body_layout

        desc = QLabel("启用此选项可封锁登录尝试失败次数过多的 IP 地址。"
                      "系统会持续读取 Windows 安全日志中的登录失败事件（4625 / 4771）。")
        desc.setWordWrap(True)
        body.addWidget(desc)
        body.addSpacing(12)

        self.chk_auto = CheckBox("启用自动封锁")
        self.chk_auto.setChecked(True)
        self.chk_auto.stateChanged.connect(lambda _s: self.sync_states())
        body.addWidget(self.chk_auto)

        indent = QWidget()
        indent_layout = QVBoxLayout(indent)
        indent_layout.setContentsMargins(26, 10, 0, 0)
        indent_layout.setSpacing(0)

        line1 = QLabel("如果在下列设置时间内，登录失败次数达到下列设置的次数，"
                       "系统会自动封锁登录者的 IP。")
        line1.setWordWrap(True)
        indent_layout.addWidget(line1)
        indent_layout.addSpacing(10)

        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(8)
        grid.setColumnMinimumWidth(0, 110)
        self.edit_attempts = self._num_edit(grid, 0, "尝试登录次数", *core.LIMITS["attempts"])
        self.edit_minutes = self._num_edit(grid, 1, "几分钟内", *core.LIMITS["minutes"])
        grid.setColumnStretch(2, 1)
        indent_layout.addLayout(grid)
        indent_layout.addSpacing(12)

        self.chk_account = CheckBox("启用账户保护（防止多 IP 分摊攻击）")
        self.chk_account.setChecked(True)
        self.chk_account.stateChanged.connect(lambda _s: self.sync_states())
        indent_layout.addWidget(self.chk_account)
        indent_layout.addSpacing(8)

        line_account = QLabel("Windows 按账户名累计失败次数；多个 IP 各试几次也可能锁账户。"
                              "达到下列阈值时，封锁参与该账户的来源 IP；无来源记录只告警。")
        line_account.setWordWrap(True)
        indent_layout.addWidget(line_account)
        indent_layout.addSpacing(10)

        grid_account = QGridLayout()
        grid_account.setHorizontalSpacing(16)
        grid_account.setVerticalSpacing(8)
        grid_account.setColumnMinimumWidth(0, 110)
        self.edit_account_attempts = self._num_edit(
            grid_account, 0, "同一账户失败", *core.LIMITS["account_attempts"])
        self.edit_account_minutes = self._num_edit(
            grid_account, 1, "统计分钟", *core.LIMITS["account_minutes"])
        grid_account.setColumnStretch(2, 1)
        indent_layout.addLayout(grid_account)
        indent_layout.addSpacing(12)

        self.chk_expiry = CheckBox("启动封锁过期")
        self.chk_expiry.setChecked(True)
        self.chk_expiry.stateChanged.connect(lambda _s: self.sync_states())
        indent_layout.addWidget(self.chk_expiry)
        indent_layout.addSpacing(8)

        line2 = QLabel("当启动封锁过期功能时，经过下列时长后，被封锁的 IP 将会被解除封锁。")
        line2.setWordWrap(True)
        indent_layout.addWidget(line2)
        indent_layout.addSpacing(10)

        grid2 = QGridLayout()
        grid2.setHorizontalSpacing(16)
        grid2.setVerticalSpacing(8)
        grid2.setColumnMinimumWidth(0, 110)
        grid2.addWidget(QLabel("封锁时长（天）"), 0, 0, Qt.AlignLeft)
        self.edit_expiry_value = QLineEdit()
        self.edit_expiry_value.setValidator(
            QIntValidator(core.LIMITS["days"][0], core.LIMITS["days"][1], self))
        self.edit_expiry_value.setFixedHeight(34)
        grid2.addWidget(self.edit_expiry_value, 0, 1)
        grid2.setColumnStretch(2, 1)
        indent_layout.addLayout(grid2)

        body.addWidget(indent)
        body.addSpacing(16)

        line3 = QLabel("创建并管理允许名单来添加您信任的 IP 地址，"
                       "或创建封锁名单来防止特定 IP 地址登录。")
        line3.setWordWrap(True)
        body.addWidget(line3)
        body.addSpacing(8)

        open_button = QPushButton("允许 / 封锁名单")
        open_button.clicked.connect(self.open_list)
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(open_button)
        row.addStretch(1)
        body.addLayout(row)
        parent.addWidget(section)

    # ---- DoS ----
    def _build_dos_section(self, parent):
        section = Section("拒绝服务（DoS）保护", expanded=True)
        self.dos_section = section
        body = section.body_layout

        row = QHBoxLayout()
        row.setSpacing(10)
        row.addWidget(QLabel("网络界面："))
        self.combo_iface = QComboBox()
        self.combo_iface.setMinimumWidth(300)
        self.combo_iface.setMaximumWidth(360)
        self.combo_iface.setFixedHeight(34)
        self.combo_iface.currentIndexChanged.connect(lambda _i: None)
        row.addWidget(self.combo_iface)
        row.addStretch(1)
        body.addLayout(row)
        body.addSpacing(12)

        desc = QLabel("拒绝服务（DoS）保护有助于防止 Internet 上的恶意攻击。")
        desc.setWordWrap(True)
        body.addWidget(desc)
        body.addSpacing(10)

        self.chk_dos = CheckBox("启用 DoS 保护")
        self.chk_dos.stateChanged.connect(lambda _s: self.sync_states())
        body.addWidget(self.chk_dos)

        indent = QWidget()
        indent_layout = QVBoxLayout(indent)
        indent_layout.setContentsMargins(26, 10, 0, 0)
        indent_layout.setSpacing(0)

        line = QLabel("当单个 IP 的并发连接数超过阈值时，临时封锁该 IP。")
        line.setWordWrap(True)
        indent_layout.addWidget(line)
        indent_layout.addSpacing(10)

        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(8)
        grid.setColumnMinimumWidth(0, 110)
        self.edit_threshold = self._num_edit(grid, 0, "并发连接阈值", *core.LIMITS["threshold"])
        self.edit_dos_minutes = self._num_edit(grid, 1, "临时封锁分钟", *core.LIMITS["block_minutes"])
        grid.setColumnStretch(2, 1)
        indent_layout.addLayout(grid)
        body.addWidget(indent)
        body.addSpacing(14)
        parent.addWidget(section)

    # ---- 最近登录失败 ----
    def _build_fail_section(self, parent):
        section = Section("最近的登录失败记录", expanded=False)
        self.fail_section = section
        body = section.body_layout
        body.addSpacing(10)

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(QLabel("时间范围："))
        self.combo_fail = QComboBox()
        self.combo_fail.setFixedHeight(34)
        self.combo_fail.setMinimumWidth(118)
        self.combo_fail.setMaximumWidth(150)
        for label, minutes in (("最近 1 小时", 60), ("最近 6 小时", 360),
                               ("最近 24 小时", 1440), ("最近 7 天", 10080)):
            self.combo_fail.addItem(label, minutes)
        self.combo_fail.setCurrentIndex(2)
        row.addWidget(self.combo_fail)

        refresh = QPushButton("刷新")
        refresh.clicked.connect(self.refresh_failures)
        row.addWidget(refresh)
        evtx = QPushButton("导入 .evtx")
        evtx.clicked.connect(self.import_evtx)
        row.addWidget(evtx)
        live = QPushButton("当前日志")
        live.clicked.connect(self.use_live_log)
        row.addWidget(live)
        row.addStretch(1)
        block_btn = QPushButton("封锁选中")
        block_btn.setObjectName("primary")
        block_btn.clicked.connect(self.block_selected_failures)
        row.addWidget(block_btn)
        body.addLayout(row)
        body.addSpacing(10)

        self.fail_table = qtui.create_table()
        self.fail_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.fail_table.setColumnCount(5)
        self.fail_table.setHorizontalHeaderLabels(["时间", "来源 IP", "账户", "事件", "说明"])
        for idx, width in enumerate((150, 190, 170, 80)):
            self.fail_table.setColumnWidth(idx, width)
        self.fail_table.horizontalHeader().setStretchLastSection(True)
        self.fail_table.setMinimumHeight(170)
        self.fail_table.setMaximumHeight(260)
        body.addWidget(self.fail_table)

        self.fail_tip = QLabel("展开本组可读取最近的登录失败事件；读取 Windows 安全日志需要管理员权限。")
        self.fail_tip.setObjectName("subtle")
        self.fail_tip.setWordWrap(True)
        body.addWidget(self.fail_tip)
        parent.addWidget(section)

        self.fail_section.header.clicked.connect(self._on_fail_header)

    def _on_fail_header(self):
        if self.fail_section.expanded:
            QTimer.singleShot(0, self.refresh_failures)

    def refresh_failures(self):
        if not core.is_admin() and not self._evtx_path:
            self.fail_tip.setText("读取失败：当前是标准用户，Windows 安全日志拒绝访问。"
                                  "请点右上角「以管理员身份重新启动」后重试。")
            return
        self._fail_query_seq += 1
        if self._fail_query_running:
            self._fail_query_pending = True
            return
        seq = self._fail_query_seq
        minutes = int(self.combo_fail.currentData() or 1440)
        path = self._evtx_path
        self._fail_query_running = True
        self.fail_tip.setText("正在读取最近的登录失败事件…")

        def work():
            try:
                rc, events, err = core.query_failures(minutes=minutes, path=path)
                self.bridge.failures.emit((events, err, path, seq))
            except Exception as exc:
                self.bridge.failures.emit(([], str(exc), path, seq))

        threading.Thread(target=work, daemon=True, name="FailureQuery").start()

    def show_failures(self, payload):
        if len(payload) == 3:
            events, err, path = payload
            seq = self._fail_query_seq
        else:
            events, err, path, seq = payload
        self._fail_query_running = False
        pending = self._fail_query_pending
        self._fail_query_pending = False
        if seq != self._fail_query_seq:
            if pending and not self._closing:
                QTimer.singleShot(0, self.refresh_failures)
            return
        if err:
            self.fail_events = []
            self.fail_table.setRowCount(0)
            self.fail_tip.setText("读取失败：%s（需要管理员权限；也可以导入从其他电脑复制的 .evtx 文件）" % err)
            self.append_log("[警告] 读取登录失败记录失败：%s" % err)
            return
        self.fail_events = events
        rows = events[:300]
        self.fail_table.setRowCount(len(rows))
        for i, ev in enumerate(rows):
            desc = "登录失败" if ev["event_id"] == 4625 else "Kerberos 预认证失败"
            cells = (ev["time"].strftime("%m-%d %H:%M:%S"),
                     ev.get("ip") or "本机/无来源",
                     ev.get("user_key") or ev.get("user") or "-",
                     str(ev["event_id"]), desc)
            for col, text in enumerate(cells):
                self.fail_table.setItem(i, col, QTableWidgetItem(text))
        source = ("来源：%s" % os.path.basename(path)) if path else "来源：当前安全日志"
        more = "，仅显示最近 300 条" if len(events) > 300 else ""
        if len(events) >= 2000:
            more += "；已达到单次查询上限 2000 条，更早记录可能未显示"
        self.fail_tip.setText("共 %d 条失败记录 · %s%s" % (len(events), source, more))
        self.append_log("[信息] 读取到最近登录失败记录 %d 条（%s）" % (len(events), source))
        if pending and not self._closing:
            QTimer.singleShot(0, self.refresh_failures)

    def block_selected_failures(self):
        model = self.fail_table.selectionModel()
        rows = sorted({i.row() for i in model.selectedRows()}) if model else []
        if not rows:
            self.fail_tip.setText("请先在表格中选中要封锁的行（按住 Ctrl 可多选）。")
            return
        ips = []
        no_source = 0
        for r in rows:
            if 0 <= r < len(self.fail_events):
                ip = self.fail_events[r].get("ip") or ""
                if not ip:
                    no_source += 1
                    continue
                if ip not in ips:
                    ips.append(ip)
        if not ips:
            self.fail_tip.setText("选中的记录没有来源 IP（本机/无来源），无法按 IP 封锁。")
            return
        if no_source:
            self.append_log("[信息] 选中记录中有 %d 条无来源地址，已跳过（无法按 IP 封锁）"
                            % no_source)
        if not core.is_admin():
            self.fail_tip.setText("需要管理员权限才能写入防火墙规则，请先以管理员身份重新启动。")
            return
        safe_ips, unsafe = [], []
        for ip in ips:
            reason = self.dangerous_block_reason(ip)
            if reason:
                unsafe.append((ip, reason))
            else:
                safe_ips.append(ip)
        if unsafe:
            self.append_log("[警告] 批量封锁跳过 %d 个可能切断本机的地址：%s" % (
                len(unsafe), "；".join("%s（%s）" % item for item in unsafe[:5])))
        if not safe_ips:
            self.fail_tip.setText("选中的地址都包含本机地址或全地址段，已全部跳过。")
            return
        added_entries, skipped_entries = self.manager.block_many([
            {"addr": ip, "note": "从失败记录加入", "source": "手动", "expires": None}
            for ip in safe_ips
        ])
        added, skipped = len(added_entries), len(skipped_entries)
        for ip, msg in skipped_entries:
            if msg:
                self.append_log("[信息] %s 未加入封锁：%s" % (ip, msg))
        self.append_log("[封锁] 失败记录中选中 %d 个地址，新增 %d 个，跳过 %d 个" % (
            len(safe_ips), added, skipped + len(unsafe)))
        self.fail_tip.setText("已处理 %d 个地址：新增封锁 %d 个，跳过 %d 个。" % (
            len(ips), added, skipped + len(unsafe)))

    def import_evtx(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择事件日志文件", "",
                                              "Windows 事件日志 (*.evtx);;所有文件 (*)")
        if not path:
            return
        self._evtx_path = path
        self.fail_section.set_expanded(True)
        self.refresh_failures()

    def use_live_log(self):
        self._evtx_path = ""
        self.fail_section.set_expanded(True)
        self.refresh_failures()

    # ---- 日志 ----
    def _build_log_section(self, parent):
        section = Section("运行日志", expanded=False)
        self.log_section = section
        body = section.body_layout
        body.addSpacing(10)

        tools = QHBoxLayout()
        tools.setSpacing(8)
        clear = QPushButton("清空")
        clear.clicked.connect(self.clear_log)
        folder = QPushButton("打开日志目录")
        folder.clicked.connect(self.open_log_dir)
        tools.addWidget(clear)
        tools.addWidget(folder)
        tools.addStretch(1)
        body.addLayout(tools)
        body.addSpacing(8)

        self.log_edit = QPlainTextEdit()
        self.log_edit.setReadOnly(True)
        self.log_edit.setMaximumBlockCount(600)
        self.log_edit.setMinimumHeight(170)
        self.log_edit.setFont(QFont("Consolas", 9))
        body.addWidget(self.log_edit, 1)
        parent.addWidget(section)

    # ---- 底部 ----
    def _build_footer(self) -> QWidget:
        footer = QWidget()
        layout = QVBoxLayout(footer)
        layout.setContentsMargins(24, 10, 24, 12)
        layout.setSpacing(8)

        line = QFrame()
        line.setObjectName("hline")
        line.setFixedHeight(1)
        layout.addWidget(line)

        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        self.dot = QLabel()
        self.dot.setFixedSize(10, 10)
        self.dot.setObjectName("statusDot")
        self.dot.setStyleSheet("background-color:#39b54a;border-radius:5px;")
        status_row.addWidget(self.dot)
        self.status_label = QLabel("正在启动…")
        self.status_label.setObjectName("muted")
        self.status_label.setFont(app_font(8.5))
        status_row.addWidget(self.status_label)
        status_row.addStretch(1)
        self.chk_autostart = CheckBox("开机自动启动")
        status_row.addWidget(self.chk_autostart)
        layout.addLayout(status_row)

        button_row = QHBoxLayout()
        button_row.setSpacing(10)
        log_link = QPushButton("运行日志")
        log_link.setObjectName("link")
        log_link.clicked.connect(self.focus_log)
        button_row.addWidget(log_link)
        button_row.addStretch(1)
        check = QPushButton("立即检查")
        check.clicked.connect(self.check_now)
        reload_btn = QPushButton("重新载入")
        reload_btn.clicked.connect(self.reload_config)
        for btn in (check, reload_btn):
            button_row.addWidget(btn)
        layout.addLayout(button_row)
        return footer

    # ------------------------------------------------------------ 辅助
    def _num_edit(self, grid, row, label, low, high) -> QLineEdit:
        grid.addWidget(QLabel(label + "："), row, 0, Qt.AlignLeft)
        edit = QLineEdit()
        edit.setFixedWidth(300)
        edit.setValidator(QIntValidator(low, high, self))
        grid.addWidget(edit, row, 1, Qt.AlignLeft)
        return edit

    # ------------------------------------------------------------ 系统托盘
    def setup_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        icon = qtui.app_icon()
        tray = QSystemTrayIcon(icon, self)
        tray.setToolTip("%s v%s" % (version.APP_NAME, version.APP_VERSION))
        menu = QMenu()
        act_open = QAction("打开主界面", self)
        act_open.triggered.connect(self.show_main)
        act_check = QAction("立即检查", self)
        act_check.triggered.connect(self.check_now)
        act_log = QAction("打开日志目录", self)
        act_log.triggered.connect(self.open_log_dir)
        act_about = QAction("关于本程序", self)
        act_about.triggered.connect(self.show_about)
        act_quit = QAction("退出", self)
        act_quit.triggered.connect(self.quit_app)
        menu.addAction(act_open)
        menu.addAction(act_check)
        menu.addAction(act_log)
        menu.addSeparator()
        menu.addAction(act_about)
        menu.addAction(act_quit)
        tray.setContextMenu(menu)
        tray.activated.connect(self.on_tray_activated)
        tray.show()
        self.tray = tray
        self.tray_menu = menu
        QApplication.instance().setQuitOnLastWindowClosed(False)

    def on_tray_activated(self, reason):
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            self.show_main()

    def show_main(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def quit_app(self):
        self._quit = True
        self.close()

    def show_about(self):
        dlg = qtui.AboutDialog(self, datetime.now().year)
        dlg.exec_()

    def notify_block(self, text: str):
        if self.tray is None:
            return
        now = time.time()
        if now - self._last_block_notify < 2.5:
            return
        self._last_block_notify = now
        self.tray.showMessage("IP 已封锁", text, QSystemTrayIcon.Information, 5000)

    # ------------------------------------------------------------ 数据
    def auto_expiry_minutes(self) -> int:
        return self.manager.auto_expiry_minutes()

    def auto_expiry_days(self) -> int:
        return max(1, int(self.store.cfg["auto"].get("days") or 1))

    def auto_expiry_text(self) -> str:
        minutes = self.auto_expiry_minutes()
        return core.human_duration(minutes) if minutes else "永久（未启用封锁过期）"

    def load_vars(self):
        self._loading = True
        try:
            cfg = self.store.cfg
            auto, dos = cfg["auto"], cfg["dos"]
            self.chk_auto.setChecked(bool(auto.get("enabled", True)))
            self.edit_attempts.setText(str(auto.get("attempts", 10)))
            self.edit_minutes.setText(str(auto.get("minutes", 5)))
            self.chk_account.setChecked(bool(auto.get("guard_account", True)))
            self.edit_account_attempts.setText(str(auto.get("account_attempts", 5)))
            self.edit_account_minutes.setText(str(auto.get("account_minutes", 10)))
            self.chk_expiry.setChecked(bool(auto.get("expiry", True)))
            self.edit_expiry_value.setText(str(auto.get("days", 1)))
            self.chk_dos.setChecked(bool(dos.get("enabled", False)))
            self.edit_threshold.setText(str(dos.get("threshold", 100)))
            self.edit_dos_minutes.setText(str(dos.get("block_minutes", 30)))
            self.chk_autostart.setChecked(bool(cfg.get("autostart", False)))
            self.load_ifaces(dos.get("interface") or "")
        finally:
            self._loading = False

    def load_ifaces(self, current: str):
        self._iface_seq += 1
        seq = self._iface_seq
        self.set_ifaces((["全部网络接口"], current, seq))

        def work():
            labels = ["全部网络接口"]
            rc, out = core.run_hidden([
                core.system_exe("powershell"), "-NoProfile", "-NonInteractive", "-Command",
                "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                "ForEach-Object { \"$($_.InterfaceAlias)|$($_.IPAddress)\" }",
            ], timeout=45)
            if rc == 0:
                for line in out.splitlines():
                    if "|" not in line:
                        continue
                    alias, ip = line.split("|", 1)
                    alias, ip = alias.strip(), ip.strip()
                    if ip.startswith("127.") or ip.startswith("169.254"):
                        continue
                    labels.append("%s (%s)" % (alias, ip))
            self.bridge.ifaces.emit((labels, current, seq))

        threading.Thread(target=work, daemon=True, name="InterfaceQuery").start()

    def set_ifaces(self, payload):
        labels, current, seq = payload
        if seq != self._iface_seq:
            return
        self.combo_iface.blockSignals(True)
        try:
            self.combo_iface.clear()
            self.combo_iface.addItems(labels)
            if current and current not in labels:
                self.combo_iface.addItem(current)
            self.combo_iface.setCurrentText(current or "全部网络接口")
        finally:
            self.combo_iface.blockSignals(False)

    def sync_states(self):
        auto_on = self.chk_auto.isChecked()
        self.edit_attempts.setEnabled(auto_on)
        self.edit_minutes.setEnabled(auto_on)
        self.chk_account.setEnabled(auto_on)
        account_on = auto_on and self.chk_account.isChecked()
        self.edit_account_attempts.setEnabled(account_on)
        self.edit_account_minutes.setEnabled(account_on)
        self.chk_expiry.setEnabled(auto_on)
        expiry_on = auto_on and self.chk_expiry.isChecked()
        self.edit_expiry_value.setEnabled(expiry_on)

        dos_on = self.chk_dos.isChecked()
        self.combo_iface.setEnabled(dos_on)
        self.edit_threshold.setEnabled(dos_on)
        self.edit_dos_minutes.setEnabled(dos_on)
        if not core.is_admin():
            for widget in self._settings_controls:
                widget.setEnabled(False)
        self.update_status()

    def _setup_autosave(self):
        """设置项改动即保存，避免只改界面、忘记点“应用”。"""
        for widget in (self.chk_auto, self.chk_account, self.chk_expiry, self.chk_dos,
                       self.chk_autostart):
            widget.stateChanged.connect(lambda *_args: self.autosave_settings())
        for edit in (self.edit_attempts, self.edit_minutes,
                     self.edit_account_attempts, self.edit_account_minutes,
                     self.edit_expiry_value, self.edit_threshold, self.edit_dos_minutes):
            edit.editingFinished.connect(self.autosave_settings)
        self.combo_iface.currentIndexChanged.connect(lambda _index: self.autosave_settings())

    def autosave_settings(self):
        if not self._closing and not self._loading:
            self.save_settings(quiet=True)

    # ------------------------------------------------------------ 引擎
    def start_engine(self):
        if os.environ.get("IPAB_PREVIEW") == "1":
            self.append_log("预览模式：未启动安全日志监视和防火墙引擎")
            return
        self.manager.start()
        self.append_log("程序已启动，等待登录失败事件")
        if self.store.load_note:
            self.append_log("[提示] " + self.store.load_note)
        if core.is_admin():
            self.append_log("已获得管理员权限，防火墙控制可用")
            QTimer.singleShot(900, self.refresh_failures)
            if self.chk_autostart.isChecked():
                threading.Thread(target=self._refresh_autostart_target,
                                 daemon=True, name="AutostartRefresh").start()
        else:
            self.append_log("未获得管理员权限，仅可查看，无法封锁 IP")

    def _refresh_autostart_target(self):
        """安装包换版本后，自启动任务仍指向旧文件；启动时静默修正。"""
        try:
            if not core.autostart_needs_refresh():
                return
            ok, msg = core.set_autostart(True)
            if ok:
                self.bridge.log.emit("[信息] 开机自启动已指向当前版本的程序")
            else:
                self.bridge.log.emit("[警告] 已启用开机自启动，但更新计划任务失败：%s" % msg)
        except Exception as exc:                                # pragma: no cover
            self.bridge.log.emit("[警告] 检查开机自启动失败：%s" % exc)

    def append_log(self, message: str):
        text = "%s  %s" % (core.now_str("%H:%M:%S"), message)
        self.log_edit.appendPlainText(text)
        self._log_queue.put("%s  %s" % (core.now_str(), message))
        section = getattr(self, "log_section", None)
        if section is not None and (message.startswith("[警告]") or message.startswith("[错误]")):
            section.set_expanded(True)
        if message.startswith("[封锁]") and "（恢复）" not in message:
            self.notify_block(message[len("[封锁]"):].strip())

    def _log_writer(self):
        while True:
            line = self._log_queue.get()
            if line is None:
                return
            try:
                core.append_file_log(core.LOG_DIR / "app.log", line)
            except Exception:
                pass

    def on_manager_change(self):
        self.update_status()
        if self.list_window is not None and not self._list_refresh_pending:
            self._list_refresh_pending = True
            QTimer.singleShot(100, self._refresh_list_window)

    def _refresh_list_window(self):
        self._list_refresh_pending = False
        if self.list_window is not None:
            self.list_window.refresh()

    def update_status(self):
        # 只取数量，不深拷贝整份配置（几千条名单时每秒一次会很浪费）。
        cfg = self.store.section("auto")
        dos_cfg = self.store.section("dos")
        block_count = self.store.count("block")
        sync = self.manager.sync_status()
        parts = ["自动封锁" + ("运行中" if cfg.get("enabled") else "已停用")]
        if cfg.get("enabled") and cfg.get("guard_account", True):
            parts.append("账户保护运行中")
        if dos_cfg.get("enabled"):
            parts.append("DoS 保护运行中")
        parts.append("已封锁 %d 个地址" % block_count)
        if sync.get("failed"):
            parts.append("防火墙同步失败")
            self.warn_sync_failure(sync.get("error") or "")
        elif sync.get("pending"):
            parts.append("防火墙同步中")
        if self.manager.last_error and cfg.get("enabled"):
            parts.append("安全日志读取异常")
        if self.manager.dos_error and dos_cfg.get("enabled"):
            parts.append("DoS 监视异常")
        checked = self.manager.last_success or self.manager.last_check
        if checked:
            parts.append("上次检查 " + checked.strftime("%H:%M:%S"))
        if not core.is_admin():
            parts.append("权限不足")
        if self._settings_error:
            parts.append("设置未保存")
        self.status_label.setText(" · ".join(parts))
        color = "#39b54a"
        if not core.is_admin() or sync.get("pending"):
            color = "#e0a03a"
        if sync.get("failed") or self.manager.last_error or self.manager.dos_error:
            color = "#d9534f"
        if not cfg.get("enabled") and not sync.get("pending"):
            color = "#9aa3ae"
        self.dot.setStyleSheet("background-color:%s;border-radius:5px;" % color)
        if self.tray is not None:
            tip = "%s v%s · 已封锁 %d 个地址" % (
                version.APP_NAME, version.APP_VERSION, block_count)
            if sync.get("failed"):
                tip += " · 防火墙同步失败"
            elif sync.get("pending"):
                tip += " · 防火墙同步中"
            if not core.is_admin():
                tip += " · 权限不足"
            self.tray.setToolTip(tip)

    def warn_sync_failure(self, detail: str):
        """防火墙同步持续失败时弹一次托盘提醒，避免只有状态栏一行小字。"""
        if self.tray is None or self._closing:
            return
        now = time.time()
        if now - self._last_sync_warn < 600:
            return
        self._last_sync_warn = now
        text = "防火墙规则写入失败，正在自动重试。"
        if detail:
            text += "\n" + str(detail)[:160]
        self.tray.showMessage("IP 自动封锁", text, QSystemTrayIcon.Warning, 6000)

    # ------------------------------------------------------------ 操作
    def _read_int(self, edit: QLineEdit, label: str, low: int, high: int) -> int:
        text = edit.text().strip()
        if not text.isdigit():
            raise ValueError("%s 请输入 %d-%d 之间的整数" % (label, low, high))
        value = int(text)
        if not low <= value <= high:
            raise ValueError("%s 请输入 %d-%d 之间的整数" % (label, low, high))
        return value

    def _needs_initial_recovery(self) -> bool:
        """配置文件缺失/首次运行且内存里没有封锁名单时，先认领现有防火墙。"""
        return self.store.config_missing() and not self.store.entries("block")

    def _ensure_initial_recovery(self):
        """任何会首次创建配置的写操作前，先认领旧规则；无法确认则暂停。"""
        if not self._needs_initial_recovery():
            return True, ""
        if core.is_admin():
            try:
                self.manager.reconcile()
            except Exception as exc:
                self.append_log("[警告] 首次运行恢复防火墙规则失败：%s" % exc)
        if not self._needs_initial_recovery():
            return True, ""
        try:
            rules, meta_error = core.firewall_rules_metadata()
        except Exception as exc:
            return False, "读取防火墙规则失败：%s" % exc
        if rules is None or rules:
            return False, ("配置文件缺失且防火墙仍有 IPAutoBlock 规则或状态未知，"
                           "已暂停修改名单：%s" % (meta_error or "请先恢复配置"))
        return True, ""

    def save_settings(self, quiet: bool) -> bool:
        if not self.store.load_ok:
            self._settings_error = "配置未成功加载，已暂停保存；请先修复或恢复 config.json"
            self.update_status()
            if not quiet:
                QMessageBox.warning(self, "配置异常", self._settings_error)
            return False
        if not core.is_admin():
            self._settings_error = "需要管理员权限才能修改设置"
            self.update_status()
            # 回退界面，避免标准用户看到“已改但没保存”的假象。
            self.load_vars()
            self.sync_states()
            if not quiet:
                QMessageBox.warning(self, "权限不足", self._settings_error)
            return False
        if self._needs_initial_recovery():
            # 首次运行还没有 config.json：先让 Manager 认领防火墙里可能存在的
            # 旧规则，避免用户先改设置时用空 block 创建配置，下次启动清掉保护。
            ready, reason = self._ensure_initial_recovery()
            if not ready:
                self._settings_error = "首次运行尚未完成防火墙规则认领，已暂停保存：%s" % reason
                self.update_status()
                if not quiet:
                    QMessageBox.warning(self, "配置尚未就绪", self._settings_error)
                return False
        try:
            attempts = self._read_int(self.edit_attempts, "尝试登录次数", *core.LIMITS["attempts"])
            minutes = self._read_int(self.edit_minutes, "几分钟内", *core.LIMITS["minutes"])
            account_attempts = self._read_int(self.edit_account_attempts, "同一账户失败",
                                              *core.LIMITS["account_attempts"])
            account_minutes = self._read_int(self.edit_account_minutes, "统计分钟",
                                             *core.LIMITS["account_minutes"])
            expiry_days = self._read_int(self.edit_expiry_value, "封锁时长（天）",
                                         *core.LIMITS["days"])
            threshold = self._read_int(self.edit_threshold, "并发连接阈值",
                                       *core.LIMITS["threshold"])
            dos_minutes = self._read_int(self.edit_dos_minutes, "临时封锁分钟",
                                         *core.LIMITS["block_minutes"])
        except ValueError as exc:
            self._settings_error = str(exc)
            self.update_status()
            if not quiet:
                QMessageBox.warning(self, "设置有误", str(exc))
            return False
        self._settings_error = ""

        new_auto = {
            "enabled": self.chk_auto.isChecked(),
            "attempts": attempts,
            "minutes": minutes,
            "expiry": self.chk_expiry.isChecked(),
            "days": expiry_days,
            "guard_account": self.chk_account.isChecked(),
            "account_attempts": account_attempts,
            "account_minutes": account_minutes,
        }
        new_dos = {
            "enabled": self.chk_dos.isChecked(),
            "interface": self.combo_iface.currentText() if self.chk_dos.isChecked() else "",
            "threshold": threshold,
            "block_minutes": dos_minutes,
        }
        new_autostart = self.chk_autostart.isChecked()

        with self.store.lock:
            previous_auto = self.store.data.get("auto")
            previous_dos = self.store.data.get("dos")
            previous_autostart = bool(self.store.data.get("autostart"))
            changed = (previous_auto != new_auto
                       or previous_dos != new_dos
                       or previous_autostart != new_autostart)
            if changed:
                self.store.data["auto"] = new_auto
                self.store.data["dos"] = new_dos
                self.store.data["autostart"] = new_autostart
                try:
                    self.store.save()
                except Exception as exc:
                    self.store.data["auto"] = previous_auto
                    self.store.data["dos"] = previous_dos
                    self.store.data["autostart"] = previous_autostart
                    self._settings_error = "设置保存失败：%s" % exc
                    self.update_status()
                    if not quiet:
                        QMessageBox.warning(self, "设置保存失败", self._settings_error)
                    return False

        if changed and previous_autostart != new_autostart:
            self.apply_autostart(new_autostart)
        if changed:
            self.manager.watcher.wake.set()
            if not quiet:
                guard = ("，账户保护 %d 次 / %d 分钟" % (account_attempts, account_minutes)
                         if self.chk_account.isChecked() else "，账户保护已关闭")
                self.append_log("设置已应用：%d 次失败 / %d 分钟%s，封锁 %s" % (
                    attempts, minutes, guard,
                    "%d 天" % expiry_days
                    if self.chk_expiry.isChecked() else "永久"))
        self.sync_states()
        return True

    def apply_autostart(self, enable: bool):
        if self._autostart_busy:
            return
        self._autostart_busy = True
        self.chk_autostart.setEnabled(False)

        def work():
            try:
                ok, msg = core.set_autostart(enable)
            except Exception as exc:
                ok, msg = False, str(exc)
            self.bridge.autostart.emit((enable, ok, msg))

        threading.Thread(target=work, daemon=True, name="AutostartSetting").start()

    def autostart_result(self, payload):
        enable, ok, msg = payload
        self._autostart_busy = False
        self.chk_autostart.setEnabled(core.is_admin())
        if ok:
            self.append_log("[信息] 开机自启动已%s" % ("启用" if enable else "停用"))
            return
        # 系统任务设置失败时回滚配置和勾选状态，避免“显示启用、实际未启用”。
        with self.store.lock:
            self.store.data["autostart"] = not enable
            if self._needs_initial_recovery():
                self.append_log("[警告] 配置缺失且封锁名单为空，已暂缓写回开机自启动状态")
            else:
                try:
                    self.store.save()
                except Exception as exc:
                    self.append_log("[警告] 回滚开机自启动配置失败：%s" % exc)
        self._loading = True
        try:
            self.chk_autostart.setChecked(not enable)
        finally:
            self._loading = False
        self.append_log("[警告] 设置开机自启动失败：%s" % msg)
        if not self._closing:
            QMessageBox.warning(self, "开机自启动",
                                "设置失败，请确认以管理员身份运行。\n%s" % msg)

    def reload_config(self):
        self.store.reload()
        self.load_vars()
        self.sync_states()
        if not self.store.load_ok:
            self.append_log("[警告] 配置仍未通过校验：%s；已暂停防火墙校准"
                            % (self.store.load_error or "未知错误"))
            if not self._closing:
                QMessageBox.warning(self, "配置无法读取",
                                    "配置仍有问题，已暂停写配置和防火墙校准：\n%s"
                                    % (self.store.load_error or self.store.load_note or "未知错误"))
            return
        if not core.is_admin():
            self.manager.watcher.wake.set()
            self.append_log("[提示] 配置已重新载入；标准用户不执行防火墙校准")
            return
        if self._needs_initial_recovery():
            # 与首次保存/退出走同一套保护：config.json 被删除后点“重新载入”
            # 不能把内存里的默认空名单直接写进防火墙，先认领旧规则。
            ready, reason = self._ensure_initial_recovery()
            if not ready:
                self.append_log(
                    "[警告] 配置缺失且防火墙仍有 IPAutoBlock 规则或状态未知，"
                    "已暂停重新校准：%s" % reason)
                return
            if self._needs_initial_recovery():
                self.append_log(
                    "[提示] 配置文件缺失且防火墙没有 IPAutoBlock 规则，"
                    "已暂缓创建空配置；修改设置或正常退出时会创建")
                return
        self.manager.request_sync()
        self.manager.watcher.wake.set()
        if self.list_window is not None:
            self.list_window.refresh()
        self.append_log("已重新载入配置，正在重新校准防火墙")

    def check_now(self):
        self.manager.watcher.wake.set()
        if core.is_admin():
            self.manager.expire_due()
        else:
            self.append_log("[提示] 标准用户仅可查看，到期解封需要管理员权限")
        self.append_log("已触发立即检查")

    def focus_log(self):
        if not self.log_section.expanded:
            self.log_section.toggle()
        self.log_edit.setFocus()

    def clear_log(self):
        self.log_edit.clear()

    def open_log_dir(self):
        try:
            core.LOG_DIR.mkdir(parents=True, exist_ok=True)
            os.startfile(str(core.LOG_DIR))
        except Exception as exc:
            QMessageBox.warning(self, "打开目录失败", str(exc))

    def open_list(self):
        if self.list_window is not None:
            self.list_window.raise_()
            self.list_window.activateWindow()
            return
        self.list_window = qtui.ListWindow(self, self)
        self.list_window.show()

    def relaunch_admin(self):
        if core.relaunch_as_admin():
            self._closing = True
            self.close()
        else:
            QMessageBox.warning(self, "无法提权",
                                "未能以管理员身份重新启动，请手动右键以管理员身份运行。")

    # ------------------------------------------------------------ 名单接口
    def list_rows(self, kind):
        rows = []
        if kind == "allow":
            for item in self.store.entries("allow"):
                rows.append({"addr": item.get("addr", ""), "note": item.get("note", ""),
                             "added": item.get("added", "")})
        else:
            for item in self.store.entries("block"):
                expires = item.get("expires")
                if expires:
                    text = str(expires).replace("T", " ")[:19]
                else:
                    text = "永久"
                rows.append({"addr": item.get("addr", ""),
                             "note": item.get("note", ""),
                             "added": item.get("added", "") or "未知",
                             "expires": text,
                             "source": item.get("source", "手动")})
        return rows

    def dangerous_block_reason(self, addr: str) -> str:
        """封锁本机地址或整个地址空间会直接切断自己，返回提示文案。"""
        if core.is_full_range(addr):
            return "该条目覆盖全部地址"
        local = core.addr_hits_any(addr, self.manager.local_ips)
        if local:
            return "该条目包含本机地址 %s" % local
        if not self.manager.local_ips_ready():
            return "本机地址尚未确认，无法判断是否会切断本机网络"
        return ""

    def confirm_dangerous_block(self, addr: str, reason: str) -> bool:
        answer = QMessageBox.question(
            self, "确认封锁",
            "即将封锁 %s。\n%s，可能导致本机服务或远程桌面连接中断。\n确定继续吗？"
            % (addr, reason),
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        return answer == QMessageBox.Yes

    def submit_new_entry(self, kind, addr, note, minutes):
        if not self.store.load_ok:
            return False, "配置未成功加载，已暂停修改名单；请先修复或恢复 config.json"
        try:
            addr = core.normalize_addr(addr)
        except core.AddrError as exc:
            return False, str(exc)
        if kind == "allow":
            if not core.is_admin():
                return False, "需要管理员权限才能修改允许名单"
            if core.is_full_range(addr):
                return False, "允许名单不能覆盖全部地址，否则自动封锁会完全失效"
            if self.store.find_entry("allow", addr):
                return False, "该地址已在允许名单中"
            ready, reason = self._ensure_initial_recovery()
            if not ready:
                return False, reason
            conflicts = [x for x in self.store.cfg["block"]
                         if x.get("addr") != addr and core.addr_overlap(x.get("addr", ""), addr)]
            if conflicts:
                return False, ("该地址与现有封锁条目 %s 重叠；为避免白名单看似生效却仍被封锁，"
                               "请先删除或调整对应封锁条目" % conflicts[0].get("addr"))
            removed_block = self.store.find_entry("block", addr)
            try:
                self.store.add_entry("allow", {"addr": addr, "note": note,
                                               "added": core.now_str("%Y-%m-%d %H:%M")})
            except Exception as exc:
                return False, "配置保存失败：%s" % exc
            if removed_block:
                ok, msg = self.manager.unblock(addr)
                if not ok:
                    self.append_log("[警告] 已加入允许名单，但解除旧封锁失败：%s" % msg)
            self.append_log("[允许] %s 已加入允许名单" % addr)
            self.manager.notify_change()
            return True, ""
        if minutes is not None:
            try:
                minutes = int(minutes)
                if minutes <= 0:
                    raise ValueError
            except (TypeError, ValueError):
                return False, "非永久封锁必须填写大于 0 的时长"
        if not core.is_admin():
            return False, "需要管理员权限才能修改防火墙"
        # 先做"必然失败"的判断，避免为一个注定被拒绝的地址弹危险确认框。
        if self.manager.is_allowed(addr):
            return False, "该地址在允许名单中，请先从允许名单移除后再封锁"
        danger = self.dangerous_block_reason(addr)
        if danger and not self.confirm_dangerous_block(addr, danger):
            return False, "已取消封锁"
        expires = datetime.now() + timedelta(minutes=minutes) if minutes is not None else None
        created, msg = self.manager.block(addr, note=note, source="手动", expires=expires)
        if not created and "已在封锁名单" not in msg:
            return False, msg
        return True, ""

    def remove_entry(self, kind, addr):
        if not self.store.load_ok:
            QMessageBox.warning(self, "配置异常",
                                "配置未成功加载，已暂停修改名单；请先修复或恢复 config.json")
            return False
        if kind == "allow":
            if not core.is_admin():
                QMessageBox.warning(self, "权限不足", "需要管理员权限才能修改允许名单。")
                return False
            ready, reason = self._ensure_initial_recovery()
            if not ready:
                QMessageBox.warning(self, "已暂停修改", reason)
                return False
            try:
                self.store.remove_entry("allow", addr)
            except Exception as exc:
                QMessageBox.warning(self, "保存失败", "配置保存失败：%s" % exc)
                return False
            self.append_log("[允许] %s 已从允许名单移除" % addr)
            self.manager.notify_change()
        else:
            ok, msg = self.manager.unblock(addr)
            if not ok:
                QMessageBox.warning(self, "解封失败", msg)
                return False
        return True

    def export_list(self, kind, path):
        rows = self.list_rows(kind)

        def safe_cell(value):
            text = str(value or "")
            return "'" + text if text.startswith(("=", "+", "-", "@")) else text

        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as fh:
                writer = csv.writer(fh)
                if kind == "allow":
                    writer.writerow(["IP 地址", "备注", "添加时间"])
                    for row in rows:
                        writer.writerow([row["addr"], safe_cell(row["note"]), row["added"]])
                else:
                    writer.writerow(["IP 地址", "备注", "封锁时间", "到期时间", "来源"])
                    for row in rows:
                        writer.writerow([row["addr"], safe_cell(row["note"]), row.get("added", ""),
                                         row["expires"], safe_cell(row["source"])])
            return True, ""
        except Exception as exc:
            return False, str(exc)

    def import_entries(self, kind, lines):
        if not self.store.load_ok:
            return 0, len([line for line in lines if line.strip() and not line.strip().startswith("#")])
        if kind == "allow" and not core.is_admin():
            return 0, len([line for line in lines if line.strip() and not line.strip().startswith("#")])
        parsed, failed = [], 0
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.replace("\t", ",").split(",")]
            try:
                addr = core.normalize_addr(parts[0])
            except core.AddrError:
                failed += 1
                continue
            parsed.append({"addr": addr, "note": parts[1] if len(parts) > 1 else ""})
        if kind == "block":
            entries = []
            unsafe = 0
            for x in parsed:
                if self.dangerous_block_reason(x["addr"]):
                    unsafe += 1
                    continue
                entries.append({"addr": x["addr"], "note": x["note"],
                                "source": "手动", "expires": None})
            if unsafe:
                self.append_log("[警告] 批量导入跳过 %d 条会切断本机/覆盖全部地址的条目" % unsafe)
            added, skipped = self.manager.block_many(entries)
            return len(added), failed + len(skipped) + unsafe

        ready, reason = self._ensure_initial_recovery()
        if not ready:
            self.append_log("[错误] 批量导入允许名单已暂停：%s" % reason)
            return 0, len([line for line in lines if line.strip() and not line.strip().startswith("#")])
        cfg = self.store.cfg
        allow_existing = {x.get("addr") for x in cfg["allow"]}
        block_entries = cfg["block"]
        candidates, seen = [], set()
        removed_blocks = []
        for item in parsed:
            addr = item["addr"]
            if core.is_full_range(addr):
                failed += 1
                continue
            if addr in allow_existing or addr in seen:
                failed += 1
                continue
            conflicts = [x for x in block_entries
                         if x.get("addr") != addr and core.addr_overlap(x.get("addr", ""), addr)]
            if conflicts:
                failed += 1
                continue
            exact = self.store.find_entry("block", addr)
            if exact:
                # 先保存允许名单，成功后再解封；避免“解封成功、允许保存失败”
                # 导致地址短暂暴露。解封失败则保留封锁（更安全）。
                removed_blocks.append(exact)
            seen.add(addr)
            item["added"] = core.now_str("%Y-%m-%d %H:%M")
            candidates.append(item)
        try:
            added = self.store.add_entries("allow", candidates)
        except Exception as exc:
            self.append_log("[错误] 批量导入允许名单保存失败：%s" % exc)
            return 0, len([line for line in lines if line.strip() and not line.strip().startswith("#")])
        for exact in removed_blocks:
            ok, msg = self.manager.unblock(exact.get("addr", ""), silent=True, notify=False)
            if not ok:
                self.append_log("[警告] 允许名单已保存，但解除旧封锁失败：%s" % msg)
        if added:
            self.append_log("[允许] 批量导入 %d 个允许地址" % len(added))
        self.manager.notify_change()
        return len(added), failed

    # ------------------------------------------------------------ 退出
    def closeEvent(self, event):
        # 有托盘时，点关闭按钮只是收进托盘，程序继续在后台监视
        if self.tray is not None and not (self._quit or self._closing):
            event.ignore()
            self.hide()
            if not self._tray_tip_shown:
                self._tray_tip_shown = True
                self.tray.showMessage(
                    "IP 自动封锁",
                    "程序已收进系统托盘，仍在后台监视登录失败事件。\n"
                    "双击托盘图标可重新打开，右键菜单里可以退出。",
                    QSystemTrayIcon.Information, 6000)
            return
        self._closing = True
        try:
            if self.store.load_ok:
                if self._needs_initial_recovery():
                    # 首次运行（没有 config.json）时先做一次认领：如果防火墙里
                    # 还留着旧的分片规则，直接保存空名单会在下次启动时清掉保护。
                    ready, reason = self._ensure_initial_recovery()
                    if ready:
                        self.store.save()
                    else:
                        self.append_log(
                            "[提示] 首次运行且防火墙仍有 IPAutoBlock 规则或状态未知，"
                            "退出时不创建空配置：%s" % reason)
                else:
                    self.store.save()
            else:
                self.append_log("[警告] 配置加载失败，退出时不覆盖原 config.json")
        except Exception as exc:
            self.append_log("[警告] 退出时保存配置失败：%s" % exc)
        # 退出前可能要等最后一批防火墙变更写完，先给个提示，避免看起来像卡死。
        try:
            self.status_label.setText("正在退出：保存配置并同步防火墙…")
            QApplication.processEvents()
        except Exception:
            pass
        try:
            self.manager.stop(flush_timeout=10)
        except Exception as exc:
            self.append_log("[警告] 停止后台线程时出错：%s" % exc)
        # 退出阶段不能再让任何后台线程开始新的防火墙写入：拿到写锁后一直持有到
        # 进程结束。否则 join 超时的守护线程可能在 Qt 已关闭后继续改规则，
        # 留下半套作用域。最多等待 60 秒，避免永久卡住退出。
        if not self.manager._firewall_lock.acquire(timeout=60):
            self.append_log("[警告] 退出时仍有防火墙写入未结束，已等待 60 秒")
        self._log_queue.put(None)
        self._log_thread.join(timeout=2)
        if self.list_window is not None:
            self.list_window.close()
        if self.tray is not None:
            self.tray.hide()
        event.accept()
        QApplication.instance().quit()


def selftest():
    print("== 地址校验 ==")
    for text, expect_ok in [("192.168.1.5", True), ("192.168.1.0/24", True),
                            ("10.0.0.1-10.0.0.9", True), ("2001:db8::1", True),
                            ("abc", False), ("1.2.3.4/33", False),
                            ("10.0.0.9-10.0.0.1", False)]:
        try:
            print("  %-22s -> %s" % (text, core.normalize_addr(text)))
            assert expect_ok, "应当报错：" + text
        except core.AddrError as exc:
            print("  %-22s -> 拒绝：%s" % (text, exc))
            assert not expect_ok, "应当通过：" + text

    print("== 名单匹配 ==")
    assert core.addr_contains("192.168.1.0/24", "192.168.1.20")
    assert core.addr_contains("10.0.0.1-10.0.0.9", "10.0.0.5")
    assert not core.addr_contains("10.0.0.1-10.0.0.9", "10.0.0.10")

    print("== 安全日志解析 ==")
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><EventID>4625</EventID>'
        '<TimeCreated SystemTime="2026-11-25T02:22:33.123456789Z"/>'
        '<EventRecordID>101</EventRecordID></System><EventData>'
        '<Data Name="TargetUserName">admin</Data><Data Name="IpAddress">203.0.113.9</Data>'
        '<Data Name="LogonType">10</Data></EventData></Event>'
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><EventID>4771</EventID>'
        '<TimeCreated SystemTime="2026-11-25T03:00:00.000000000Z"/>'
        '<EventRecordID>102</EventRecordID></System><EventData>'
        '<Data Name="IpAddress">198.51.100.7</Data></EventData></Event>'
    )
    events = core.parse_security_events(xml)
    for ev in events:
        print("  #%s %s %s %s" % (ev["record_id"], ev["time"].strftime("%H:%M:%S"),
                                  ev["event_id"], ev["ip"]))
    assert len(events) == 2 and events[0]["ip"] == "203.0.113.9"

    print("== 运行环境 ==")
    print("  管理员:", core.is_admin())
    print("  配置目录:", core.app_dir())
    print("  网络连接样本:", len(core.netstat_connections()))
    print("自检完成")


def main():
    for arg in sys.argv[1:]:
        if arg == "--selftest":
            selftest()
            return

    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                "GK2.IPAutoBlock")
        except Exception:
            pass

    guard, exists = core.single_instance_guard()
    if exists:
        # 等旧实例退出；注意 exited 分支不能只依赖 another_instance_running：
        # 旧实例退出后必须重新获取互斥量，否则新实例会在没有保护的情况下启动。
        # 提权重启时旧实例要先保存配置并等待防火墙同步，给它更长的退出时间。
        wait_seconds = 60 if "--wait-instance" in sys.argv[1:] else 15
        for _ in range(max(1, int(wait_seconds / 0.4))):
            time.sleep(0.4)
            if not core.another_instance_running():
                break
        if core.another_instance_running():
            app = QApplication(sys.argv)
            QMessageBox.information(None, "IP 自动封锁",
                                    "程序已经在运行。\n请从系统托盘图标打开主界面。")
            return
        guard, exists = core.single_instance_guard()
        if exists:
            app = QApplication(sys.argv)
            QMessageBox.information(None, "IP 自动封锁",
                                    "程序已经在运行。\n请从系统托盘图标打开主界面。")
            return

    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(app_font(9))
    app.setStyleSheet(qtui.stylesheet())
    app.setWindowIcon(qtui.app_icon())
    window = App()
    if "--minimized" in sys.argv[1:] and window.tray is not None:
        window.hide()
    else:
        window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
