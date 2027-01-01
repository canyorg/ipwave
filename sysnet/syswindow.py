"""System window: processor, memory, battery and disks on top, the processes below."""
from __future__ import annotations

from collections import deque

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (QCheckBox, QDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMenu, QPushButton, QTableWidget, QTableWidgetItem,
                               QTabWidget, QVBoxLayout, QWidget)

from . import app as A
from . import block, conns, cpulimit, net, sysinfo
from .i18n import T
from .qsafe import QMessageBox, popup
from .machinepages import DiskPage, StartPage
from .powerpage import LimitPage
from .reports import EMPTY, FRAME, FanReport, HeatReport, LoadReport, MemoryReport, Report, fan_text, heat_color, hours, load_color
from .sysinfo import Look, Process

class Overview(QWidget):
    """Drawn like a terminal monitor"""
    KEEP, ROW = 60, 22

    def __init__(self, name: str):
        super().__init__()
        self.name, self.look = name, Look()
        self.cores: list[deque] = []
        self.temps: list[deque] = []
        self.setMinimumHeight(self.wanted())

    def columns(self) -> int:
        return 2 if len(self.look.cores) <= 16 else 3 if len(self.look.cores) <= 24 else 4

    def wanted(self) -> int:
        n = len(self.look.cores)
        return max(286, 96 + -(-n // self.columns()) * self.ROW)

    def show_look(self, look: Look):
        self.look = look
        if len(self.cores) != len(look.cores):
            self.cores = [deque(maxlen=self.KEEP) for _ in look.cores]
            self.temps = [deque(maxlen=self.KEEP) for _ in look.cores]
        for history, value in zip(self.cores, look.cores):
            history.append(value)
        for history, value in zip(self.temps, look.core_temps):
            history.append(value)
        self.setMinimumHeight(self.wanted())
        self.update()

    # -- drawing

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        width = (self.width() - 12) * 0.58
        self._cpu(p, QRectF(0, 8, width, self.height() - 10))
        x, w = width + 12, self.width() - width - 12
        disks = self.look.disks[:3]
        tall = [30 + 22 * (2 if self.look.swap and self.look.swap.total else 1), 30 + 22 * max(1, len(disks))]
        rest = self.height() - 10 - sum(tall) - 24
        y = 8
        self._memory(p, QRectF(x, y, w, tall[0]))
        y += tall[0] + 12
        self._disks(p, QRectF(x, y, w, tall[1]), disks)
        y += tall[1] + 12
        self._battery(p, QRectF(x, y, w, rest))

    def _box(self, p, r: QRectF, title: str, right: str = "", tint: QColor | None = None):
        p.setBrush(QColor("#10141c"))
        p.setPen(QPen(FRAME, 1))
        p.drawRoundedRect(r, 6, 6)
        p.setFont(A.ui_font(12, True, True))
        fm = p.fontMetrics()
        for text, left in ((title, True), (right, False)):
            if text:
                w = fm.horizontalAdvance(text)
                x = r.left() + 14 if left else r.right() - 14 - w
                p.fillRect(QRectF(x - 5, r.top() - 2, w + 10, 4), QColor("#161b26"))
                p.fillRect(QRectF(x - 5, r.top() + 0.5, w + 10, 3), QColor("#10141c"))
                self._text(p, x, r.top() - 8, w + 2, text, A.TEXT if left or not tint else tint, True)

    @staticmethod
    def _text(p, x, y, w, text, color, bold=False, right=False, size=11):
        p.setFont(A.ui_font(size, bold, True))
        p.setPen(color)
        text = p.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, int(w) + 1)
        p.drawText(QRectF(x, y, w, 16), Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignRight if right else Qt.AlignmentFlag.AlignLeft), text)

    @staticmethod
    def _blocks(p, x, y, w, percent, color=load_color, h=9.0):
        """■■■■□□□□"""
        n = max(1, int(w // 8))
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            on = percent > 0 and i < max(1, round(n * percent / 100))
            p.setBrush(color(100 * (i + 1) / n) if on else EMPTY)
            p.drawRoundedRect(QRectF(x + i * 8, y, 6, h), 1, 1)

    @staticmethod
    def _spark(p, x, y, w, h, values, low, high, color):
        """Newest on the right, a dot line where nothing happens"""
        n = int(w // 4)
        shown = list(values)[-n:]
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            j = i - (n - len(shown))
            v = shown[j] if j >= 0 else None
            tall = 2.0 if v is None else max(2.0, h * min(1.0, max(0.0, (v - low) / (high - low))))
            p.setBrush(EMPTY if v is None else color(v))
            p.drawRect(QRectF(x + i * 4, y + h - tall, 3, tall))

    def _heat(self, p, right, y, temp):
        if temp is not None:
            self._text(p, right - 46, y, 46, f"{temp:.0f}°C", heat_color(temp), right=True)

    def _cpu(self, p, r: QRectF):
        k = self.look
        self._box(p, r, self.name or "CPU", f"{T['h_temp']} {k.temp:.0f}°C" if k.temp is not None else "",
                  heat_color(k.temp) if k.temp is not None else None)
        x, w, y = r.left() + 12, r.width() - 24, r.top() + 16
        self._text(p, x, y, 34, "CPU", A.TEXT, True)
        self._blocks(p, x + 38, y + 3.5, w - 38 - 46, k.cpu)
        self._text(p, x + w - 44, y, 44, f"{k.cpu:.0f}%", load_color(k.cpu), True, True)
        columns, n = self.columns(), len(k.cores)
        rows, wide = -(-n // columns) if n else 0, w / columns
        for column in range(columns if n else 0):              # what the two numbers mean
            left, room = x + column * wide, wide - (12 if column < columns - 1 else 0)
            self._text(p, left + 30, y + 23, 90, T["h_use"], A.DIM, size=9)
            if k.temp is not None:
                self._text(p, left + room - 90, y + 23, 90, T["h_temp"], A.DIM, right=True, size=9)
        y += 42
        step = min(44.0, max(self.ROW, (r.bottom() - 26 - y) / rows)) if rows else 0
        tall = min(24.0, step - 10)
        for i, value in enumerate(k.cores):
            column, row = divmod(i, rows)
            cx, cy, cw = x + column * wide, y + row * step, wide - (12 if column < columns - 1 else 0)
            temp = k.core_temps[i] if i < len(k.core_temps) else None
            tail = 48 if temp is not None else 0
            self._text(p, cx, cy, 28, f"C{i}", A.TEXT, True)
            room = cw - 30 - 38 - tail - 4
            small = 26 if temp is not None and room > 90 else 0
            self._spark(p, cx + 30, cy + 14 - tall, room - (small + 6 if small else 0), tall, self.cores[i], 0, 100, load_color)
            if small:
                self._spark(p, cx + cw - tail - 38 - small - 4, cy + 14 - tall, small, tall, self.temps[i], 35, 100, heat_color)
            self._text(p, cx + cw - tail - 38, cy, 36, f"{value:.0f}%", load_color(value), right=True)
            self._heat(p, cx + cw, cy, temp)
        if k.ghz:
            fan = f"  ·  {T['fan_report']} {fan_text(k.fan)}" if k.fan is not None else ""
            self._text(p, x, r.bottom() - 22, w * 0.62, T["clock"].format(n=f"{k.ghz:.1f}") + fan, A.DIM)
        if k.load:
            self._text(p, x, r.bottom() - 22, w, f"{T['load_avg']}: " + " ".join(f"{v:.2f}" for v in k.load), A.DIM, right=True)

    def _bar_line(self, p, r, y, name, percent, text):
        x, w = r.left() + 12, r.width() - 24
        self._text(p, x, y, 62, name, A.TEXT, True)
        words = w - 66 - 88 - 40
        self._blocks(p, x + 66, y + 3.5, 82, percent)
        self._text(p, x + 66 + 80, y, 40, f"{percent:.0f}%", load_color(percent), True, True)
        self._text(p, x + w - words, y, words, text, A.DIM, right=True, size=10)

    def _memory(self, p, r):
        self._box(p, r, T["ram"])
        for i, (name, m) in enumerate((("RAM", self.look.memory), (T["swap"], self.look.swap))):
            if m and m.total:
                free = getattr(m, "available", m.free if name != "RAM" else 0)
                self._bar_line(p, r, r.top() + 14 + 22 * i, name, m.percent,
                               T["free_of"].format(free=net.human_size(free), total=net.human_size(m.total)))

    def _disks(self, p, r, disks):
        self._box(p, r, T["disk"])
        for i, d in enumerate(disks):
            name = d.path if len(d.path) < 9 else d.path.rstrip("/\\").replace("\\", "/").rsplit("/", 1)[-1]
            self._bar_line(p, r, r.top() + 14 + 22 * i, name, d.percent,
                           T["free_of"].format(free=net.human_size(d.free), total=net.human_size(d.total)))

    def battery_lines(self) -> list[tuple[str, QColor]]:
        b = self.look.battery
        if not b:
            return [(T["b_none"], A.DIM)]
        if b.state == "full":
            first = T["b_full"]
        elif b.hours is None:
            first = T["b_wait"]
        else:
            first = T["b_left" if b.state == "discharging" else "b_until"].format(time=hours(b.hours))
        if b.watts:
            first += f"  ·  {b.watts:.1f} W"
        low = b.state == "discharging" and (b.percent <= 15 or (b.hours is not None and b.hours < 0.5))
        lines = [(first, A.WARN if low else A.TEXT)]
        if b.health is not None:
            health = b.real_health
            color = A.MAYBE if health is None else A.GOOD if health >= 80 else A.MAYBE if health >= 60 else A.WARN
            word = T["b_unsure"] if health is None else T["b_health"].format(n=T.percent(round(health))) + (f" ({T['b_measured']})" if b.measured else "")
            lines.append(("  ·  ".join([word] + ([T["b_cycles"].format(n=b.cycles)] if b.cycles else [])), color))
            if health is None:
                lines.append((T["b_claims"].format(n=T.percent(round(b.health)), c=b.cycles), A.DIM))
                lines.append((T["b_measure"], A.DIM))
            else:
                lines.append((T["b_new"].format(full=f"{b.measured or b.full_wh:.0f}", new=f"{b.new_wh:.0f}"), A.DIM))
        return lines

    def _battery(self, p, r):
        b = self.look.battery
        self._box(p, r, T["battery"], f"{b.percent:.0f}%" if b else "")
        x, y, w = r.left() + 12, r.top() + 14, r.width() - 24
        if b:
            self._blocks(p, x, y + 3, w, b.percent, lambda _: A.WARN if b.percent <= 15 else A.MAYBE if b.percent <= 30 else A.GOOD, 10)
            y += 20
        for text, color in self.battery_lines():
            if y + 14 < r.bottom():
                self._text(p, x, y, w, text, color)
                y += 17


class Meterbar(QTableWidgetItem):
    """Sorts by its number"""

    def __init__(self, text: str, value: float):
        super().__init__(text)
        self.value = value
        self.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    def __lt__(self, other):
        return self.value < getattr(other, "value", 0)


class SystemWindow(QDialog):
    def __init__(self, panel: A.Panel, search: str = ""):
        super().__init__()
        self.panel = panel
        self.setWindowTitle("SysNet Monitoring — " + T["sys_title"])
        self.resize(980, 860)
        self.view = Overview(panel.cpu_name)
        self.search = QLineEdit(search)
        self.search.setPlaceholderText(T["proc_search"])
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.fill)
        self.by_program = QCheckBox(T["proc_group"])
        self.by_program.setChecked(panel.cfg.value("group_processes", True, bool))
        self.by_program.toggled.connect(self.regroup)
        self.count = QLabel()
        self.table = A.HistoryWindow._table(T["proc_cols"], stretch=0)
        head = self.table.horizontalHeader()
        for x, wide in enumerate((0, 80, 120, 80, 90, 110, 90)):       # fixed: measuring every cell each time costs a lot
            if wide:
                head.setSectionResizeMode(x, QHeaderView.ResizeMode.Interactive)
                self.table.setColumnWidth(x, wide)
        head.setSortIndicatorShown(True)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(3, Qt.SortOrder.DescendingOrder)
        self.table.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.open_menu)
        self.table.itemSelectionChanged.connect(self.name_buttons)
        self.table.cellDoubleClicked.connect(lambda *_: self.details())
        self.stop, self.force = QPushButton(T["proc_end"]), QPushButton(T["proc_kill"])
        self.stop.clicked.connect(lambda: self.end(False))
        self.force.clicked.connect(lambda: self.end(True))
        close = QPushButton(T["close"])
        close.clicked.connect(self.close)
        top, bottom = QHBoxLayout(), QHBoxLayout()
        top.addWidget(self.search, 1)
        top.addWidget(self.by_program)
        top.addWidget(self.count)
        for b in (self.stop, self.force, close):
            b.setAutoDefault(False)
        bottom.addWidget(self.stop)
        bottom.addWidget(self.force)
        bottom.addStretch()
        bottom.addWidget(close)
        page = QWidget()
        inner = QVBoxLayout(page)
        inner.addLayout(top)
        inner.addWidget(self.table, 1)
        self.report, self.load_report, self.memory_report, self.fan_report = (kind(panel) for kind in (HeatReport, LoadReport, MemoryReport, FanReport))
        self.limit_page, self.disk_page, self.start_page = LimitPage(panel), DiskPage(panel), StartPage(panel)
        reports = (self.report, self.load_report, self.memory_report, self.fan_report)
        for report in reports:
            report.limit_wanted.connect(lambda: self.tabs.setCurrentWidget(self.limit_page))
        self.tabs = QTabWidget()
        for part, name in zip((page, *reports, self.limit_page, self.disk_page, self.start_page), T["sys_tabs"].split("|")):
            self.tabs.addTab(part, name)
        self.tabs.currentChanged.connect(self.changed_tab)
        box = QVBoxLayout(self)
        box.addWidget(self.view)
        box.addWidget(self.tabs, 1)
        box.addLayout(bottom)
        self._tick = A.timer(self, 60_000)
        self._tick.timeout.connect(self.look_again)
        self._tick.start()
        self.processes: list[Process] = []
        self.paused = False
        if panel.system:
            self.show_look(panel.system)
        self.name_buttons()

    def changed_tab(self, i: int):
        for b in (self.stop, self.force):
            b.setVisible(i == 0)
        self.look_again()

    def look_again(self):
        """Only what is visible; the processes come by themselves"""
        seen = self.tabs.currentWidget()
        if isinstance(seen, Report):
            limit = cpulimit.now()
            seen.limit.setText(T["l_button"].format(n=T.percent(limit)) if limit else T["l_open"])
            seen.fill()
        elif seen in (self.limit_page, self.disk_page, self.start_page):
            seen.fill()

    def closeEvent(self, e):
        self._tick.stop()
        super().closeEvent(e)
        self.panel.watch_system(False)

    def show_look(self, look: Look):
        self.view.show_look(look)
        if look.processes is not None:
            self.processes = look.processes
            self.fill()

    def regroup(self, on: bool):
        self.panel.cfg.setValue("group_processes", on)
        self.table.clearSelection()
        self.fill()

    def rows(self) -> list[tuple[str, list[Process]]]:
        """(key that survives an update, processes in this row)"""
        word = self.search.text().strip().lower()
        found = [p for p in self.processes if not word or word in p.name.lower() or word in p.user.lower() or word == str(p.pid)]
        if self.by_program.isChecked():
            return [(g.name, g.members) for g in sysinfo.group(found)]
        return [(f"{p.pid} {p.start}", [p]) for p in found]

    def fill(self):
        if self.paused:
            return
        t, chosen, seen = self.table, set(self.chosen_keys()), t_scroll(self.table)
        rows = self.rows()
        self.count.setText(T["proc_count"].format(n=sum(len(m) for _, m in rows)))
        t.setUpdatesEnabled(False)
        t.blockSignals(True)
        t.setSortingEnabled(False)
        t.setRowCount(len(rows))
        for y, (key, members) in enumerate(rows):
            first, cpu, memory = members[0], sum(p.cpu for p in members), sum(p.memory for p in members)
            many = len(members) > 1
            users = sorted({p.user for p in members})
            name = QTableWidgetItem(f"{first.name}  ×{len(members)}" if many else first.name)
            name.setData(Qt.ItemDataRole.UserRole, key)
            states = {p.state for p in members}
            items = [name, Meterbar("—" if many else str(first.pid), min(p.pid for p in members)),
                     QTableWidgetItem(users[0].rsplit("\\", 1)[-1] + (" …" if len(users) > 1 else "")), Meterbar(f"{cpu:.1f}%", cpu),
                     Meterbar(net.human_size(memory), memory), Meterbar(str(sum(p.threads for p in members)), sum(p.threads for p in members)),
                     QTableWidgetItem("running" if "running" in states else "zombie" if states == {"zombie"} else first.state)]
            if cpu >= 1:
                items[3].setForeground(load_color(min(100, cpu * 2)))
            for x, item in enumerate(items):
                t.setItem(y, x, item)
        t.setSortingEnabled(True)
        t.clearSelection()
        if chosen:
            t.setSelectionMode(QTableWidget.SelectionMode.MultiSelection)
            for y in range(t.rowCount()):
                if t.item(y, 0).data(Qt.ItemDataRole.UserRole) in chosen:
                    t.selectRow(y)
            t.setSelectionMode(QTableWidget.SelectionMode.ExtendedSelection)
        t.verticalScrollBar().setValue(seen)
        t.blockSignals(False)
        t.setUpdatesEnabled(True)
        self.name_buttons()

    def chosen_keys(self) -> list[str]:
        return [self.table.item(i.row(), 0).data(Qt.ItemDataRole.UserRole) for i in self.table.selectionModel().selectedRows()]

    def chosen(self) -> list[Process]:
        keys = set(self.chosen_keys())
        return [p for key, members in self.rows() if key in keys for p in members]

    def name_buttons(self):
        on = bool(self.table.selectionModel().selectedRows())
        self.stop.setEnabled(on)
        self.force.setEnabled(on)

    def flow(self) -> conns.Flow | None:
        found = self.chosen()
        if not found:
            return None
        p = max(found, key=lambda p: p.cpu)
        return conns.Flow(p.name, "", "", 0, pid=p.pid, exe=conns.Connections._exe(p.pid) if conns.LINUX else "", user=p.user)

    def details(self):
        if f := self.flow():
            self.panel.show_details(f)

    def build_menu(self) -> QMenu:
        m, f = QMenu(self), self.flow()
        m.addAction(T["what"]).triggered.connect(self.details)
        if f:
            self.panel.add_app_block(m, f, self)
        m.addSeparator()
        m.addAction(T["proc_end"]).triggered.connect(lambda: self.end(False))
        m.addAction(T["proc_kill"]).triggered.connect(lambda: self.end(True))
        return m

    def open_menu(self, pos):
        if self.table.rowAt(pos.y()) >= 0 and self.chosen():
            self.paused = True               # the list stands still while its menu is open
            popup(self.build_menu(), self.table.viewport().mapToGlobal(pos))
            self.paused = False

    def end(self, force: bool):
        found = self.chosen()
        if not found:
            return
        names = list(dict.fromkeys(p.name for p in found))
        name = ", ".join(names[:3]) + (" …" if len(names) > 3 else "")
        if len(found) > len(names):
            name += f" (×{len(found)})"
        words = [T["proc_ask_kill" if force else "proc_ask"].format(name=name)]
        words += [T["proc_session"].format(name=n) for n in names if sysinfo.SESSION.fullmatch(n)][:2]
        foreign = [p for p in found if not p.mine]
        if foreign and block.supported():
            words.append(T["proc_root"])
        self.paused = True
        yes = QMessageBox.question(self, "SysNet Monitoring", "\n\n".join(words)) == QMessageBox.StandardButton.Yes
        self.paused = False
        if yes:
            self.panel.end_processes(found, force, self)


def t_scroll(table: QTableWidget) -> int:
    return table.verticalScrollBar().value()
