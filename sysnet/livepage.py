"""Pages of the system window: the last minute of processor, disk, network and memory, and who uses a file"""
from __future__ import annotations

from collections import deque

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QLabel, QLineEdit, QTableWidgetItem, QVBoxLayout, QWidget

from . import app as A
from . import holders, live, net, sysinfo
from .drawn import Drawn
from .i18n import T
from .machinepages import Background
from .powerpage import button
from .probe import WIN, clean
from .reports import EMPTY, MEMORY, WARM, fan_text, load_color
from .sysinfo import Look

SHOWN = 60                                  # seconds
GRID = QColor("#1c2433")


def nice(value: float) -> float:
    """The next round number above, as the upper end of a chart"""
    step = 10 ** (len(str(int(value))) - 1)
    return next(n * step for n in (1, 2, 5, 10) if n * step >= value)


def most(pairs, text, n=3) -> str:
    """firefox 12%  ·  code 5%"""
    best = sorted((p for p in pairs if p[1]), key=lambda p: -p[1])[:n]
    return "  ·  ".join(f"{clean(name, 24)} {text(value)}" for name, value in best) or "—"


class Chart(Drawn):
    """One box: a title, the last minute, and two lines below it. With two rows of values the second one hangs down."""

    def __init__(self, key: str, color=None, two=False):
        super().__init__()
        self.key, self.color, self.two = key, color, two
        self.values: deque = deque(maxlen=600)        # (moment, first, second or line)
        self.right, self.best, self.now = "", "", 0.0
        self.facts: list[tuple[str, QColor]] = []     # in the color that they have in the chart
        self.tint = A.TEXT
        self.setMinimumHeight(150)

    def add(self, moment: float, first: float | None, second: float | None = None):
        self.now = moment
        self.values.append((moment, first, second))
        while self.values and moment - self.values[0][0] > SHOWN + 5:
            self.values.popleft()

    def tell(self, right: str, facts: list[tuple[str, QColor]], best: str, tint=A.TEXT):
        self.right, self.facts, self.best, self.tint = right, facts, best, tint
        self.update()

    def top(self) -> float:
        return nice(max(100_000.0, *(v or 0 for _, a, b in self.values for v in (a, b)))) if self.two and self.values else 100.0

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(0, 8, self.width() - 1, self.height() - 9)
        self._box(p, r, T[self.key] if self.key != "CPU" else "CPU", self.right, self.tint)
        area = QRectF(r.left() + 12, r.top() + 14, r.width() - 24, r.height() - 58)
        top, half = self.top(), area.height() / 2
        p.setPen(QPen(GRID, 1))
        for share in (0, 0.5, 1):
            p.drawLine(QPointF(area.left(), area.top() + area.height() * share), QPointF(area.right(), area.top() + area.height() * share))
        slots = max(20, int(area.width() // 7))
        wide = area.width() / slots
        columns: list[list] = [[] for _ in range(slots)]
        for moment, a, b in self.values:
            i = slots - 1 - int((self.now - moment) / SHOWN * slots)
            if 0 <= i < slots:
                columns[i].append((a, b))
        last, line = None, []
        p.setPen(Qt.PenStyle.NoPen)
        for i, found in enumerate(columns):
            if found:                                 # several looks in one column: the highest counts
                last = tuple(max((v for v in side if v is not None), default=None) for side in zip(*found))
            x = area.left() + i * wide
            if last is None:
                p.setBrush(EMPTY)
                p.drawRect(QRectF(x, area.top() + half - 1 if self.two else area.bottom() - 2, wide - 2, 2))
                continue
            a, b = last
            if self.two:
                for v, color, down in ((a, A.DOWN, False), (b, A.UP, True)):
                    tall = max(1.0, (half - 1) * min(1.0, (v or 0) / top))
                    p.setBrush(color if v else EMPTY)
                    p.drawRoundedRect(QRectF(x, area.top() + half + (1 if down else -tall), wide - 2, tall), 1, 1)
            else:
                tall = max(2.0, area.height() * min(100.0, a or 0) / 100)
                p.setBrush(self.color(a) if a else EMPTY)
                p.drawRoundedRect(QRectF(x, area.bottom() - tall, wide - 2, tall), 1, 1)
                if b is not None:
                    line.append(QPointF(x + wide / 2 - 1, area.bottom() - area.height() * min(100.0, b) / 100))
        p.setPen(QPen(WARM, 1.6))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPolyline(line)
        if self.two:
            text = net.human_rate(top)
            p.fillRect(QRectF(area.left(), area.top(), 62, 14), QColor(16, 20, 28, 200))
            self._text(p, area.left() + 2, area.top() - 1, 70, text, A.DIM, size=9)
        x = area.left()
        for i, (text, color) in enumerate(self.facts):
            text = ("  ·  " if i else "") + text
            self._text(p, x, r.bottom() - 39, max(0, area.right() - x), text, color, size=10)
            x += p.fontMetrics().horizontalAdvance(text)
        name = T["v_most"] + ": "
        self._text(p, area.left(), r.bottom() - 21, 110, name, A.DIM, size=10)
        gap = p.fontMetrics().horizontalAdvance(name)
        self._text(p, area.left() + gap, r.bottom() - 21, area.width() - gap, self.best, A.TEXT, size=10)


class LivePage(QWidget):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.groups, self.recent = panel, [], deque(maxlen=6)
        self.head = QLabel(T["wait"])
        self.head.setTextFormat(Qt.TextFormat.PlainText)
        self.head.setWordWrap(True)
        self.cpu, self.disk = Chart("CPU", load_color), Chart("disk", two=True)
        self.net, self.memory = Chart("v_net", two=True), Chart("ram", MEMORY.color)
        note = QLabel(T["v_note"] + T["v_note_windows" if WIN else "v_note_linux"])
        note.setWordWrap(True)
        box = QVBoxLayout(self)
        box.addWidget(self.head)
        for pair in ((self.cpu, self.disk), (self.net, self.memory)):
            row = QHBoxLayout()
            for chart in pair:
                row.addWidget(chart, 1)
            box.addLayout(row, 1)
        box.addWidget(note)

    def line(self) -> tuple[float, float]:
        """Bytes per second that this line can do: the contract, or what the speed tests usually reach"""
        n, down, up = self.panel.speeds.average()
        contract = self.panel.cfg.value("expected", 0, int)
        return (contract or down) * 125_000, up * 125_000

    def rates(self) -> tuple[float, float]:
        """The panel measures twice a second, this page less often"""
        last = [list(side)[-3:] for side in (self.panel.down, self.panel.up)]
        return tuple(sum(v) / len(v) for v in last)

    def show_look(self, look: Look, moment: float | None = None):
        moment = A.time.monotonic() if moment is None else moment
        if look.processes is not None:
            self.groups = sysinfo.group(look.processes)
        now, (down, up), room, groups = look.live, self.rates(), self.line(), self.groups
        used = look.memory.percent if look.memory else 0.0
        full = max((100 * v / r for v, r in zip((down, up), room) if r), default=None)
        self.cpu.add(moment, look.cpu, now.clock)
        self.disk.add(moment, now.read, now.write)
        self.net.add(moment, down, up)
        self.memory.add(moment, used)
        by = {side: [(g.name, getattr(g, side) or 0) for g in groups] for side in ("cpu", "memory")}
        moved = [(g.name, (g.read or 0) + (g.write or 0)) for g in groups]
        rest = now.read + now.write - sum(v for _, v in moved)
        if not WIN and rest > 200_000 and rest > 0.3 * (now.read + now.write):
            moved.append((T["v_rest"], rest))         # of other users, which Linux does not tell
        talk: dict[str, float] = {}
        for f in self.panel.flows.flows if self.panel.flows else ():
            talk[self.panel.app_name(f)] = talk.get(self.panel.app_name(f), 0) + f.total
        percent = lambda v: T.percent(round(v)) if v >= 1 else "< " + T.percent(1)      # noqa: E731
        share = f" ({T.percent(round(now.clock))})" if now.clock is not None else ""
        facts = [(T["clock"].format(n=f"{look.ghz:.1f}") + share, WARM if share else A.DIM)] if look.ghz else []
        facts += [(f"{look.temp:.0f} °C", A.DIM)] if look.temp is not None else []
        facts += [(f"{T['fan_report']} {fan_text(look.fan)}", A.DIM)] if look.fan is not None else []
        self.cpu.tell(T.percent(round(look.cpu)), facts, most(by["cpu"], percent), load_color(look.cpu))
        self.disk.tell(T["v_busy"].format(n=T.percent(round(now.busy))) if now.busy is not None else "",
                       [(f"{T['v_read']} {net.human_rate(now.read)}", A.DOWN), (f"{T['v_write']} {net.human_rate(now.write)}", A.UP)], most(moved, net.human_rate), load_color(now.busy or 0))
        self.net.tell(T["v_line"].format(n=T.percent(round(min(100, full)))) if full is not None else "",
                      [(f"↓ {net.human_rate(down)}", A.DOWN), (f"↑ {net.human_rate(up)}", A.UP)], most(talk.items(), net.human_rate), load_color(full or 0))
        words = [T["free_of"].format(free=net.human_size(look.memory.available), total=net.human_size(look.memory.total))] if look.memory else []
        words += [T["v_faults"].format(n=f"{now.faults:.0f}")] if now.faults is not None else []
        self.memory.tell(T.percent(round(used)), [(w, A.DIM) for w in words], most(by["memory"], net.human_size), MEMORY.color(used))
        self.recent.append((look.cpu, now.busy or 0, full or 0, used, now.faults or 0))
        kind = live.tight(*(sum(v) / len(v) for v in zip(*self.recent))) if len(self.recent) >= 3 else ""
        pairs = {live.CPU: by["cpu"], live.DISK: moved, live.NET: list(talk.items()), live.MEMORY: by["memory"]}.get(kind, [])
        best = max(pairs, key=lambda p: p[1], default=("—", 0))[0]
        self.head.setText(T["v_calm"] if not kind else T["v_" + {"net": "network"}.get(kind, kind)].format(app=clean(best, 40)))
        self.head.setStyleSheet(f"color: {(A.MAYBE if kind else A.GOOD).name()}; font-size: 14px; font-weight: 600;")


class FilePage(Background):
    """Who uses this file?"""

    def __init__(self, panel: A.Panel, window):
        super().__init__()
        self.panel, self.window, self.answer = panel, window, holders.Answer()
        self.input = QLineEdit()
        self.input.setPlaceholderText(T["f_hint_win" if WIN else "f_hint"])
        self.input.setClearButtonEnabled(True)
        self.input.returnPressed.connect(self.search)
        self.go = button(T["f_search"], self.search)
        intro, self.head, hint = QLabel(T["f_head"]), QLabel(), QLabel(T["f_force_hint"])
        for w in (intro, self.head, hint):
            w.setWordWrap(True)
            w.setTextFormat(Qt.TextFormat.PlainText)
        self.table = A.HistoryWindow._table(T["f_cols"], stretch=4)
        self.stop, self.force = button(T["proc_end"], lambda: self.end(False)), button(T["proc_kill"], lambda: self.end(True))
        self.table.itemSelectionChanged.connect(self.name_buttons)
        row, low, box = QHBoxLayout(), QHBoxLayout(), QVBoxLayout(self)
        row.addWidget(self.input, 1)
        for b in (button(T["f_file"], self.pick_file), button(T["f_folder"], self.pick_folder), self.go):
            row.addWidget(b)
        low.addWidget(self.stop)
        low.addWidget(self.force)
        low.addWidget(hint, 1)
        for part in (intro, row, self.head, self.table, low):
            box.addLayout(part) if isinstance(part, QHBoxLayout) else box.addWidget(part, int(part is self.table))
        self.name_buttons()

    def pick_file(self):
        self.take(QFileDialog.getOpenFileName(self, T["f_file"])[0])

    def pick_folder(self):
        self.take(QFileDialog.getExistingDirectory(self, T["f_folder"]))

    def take(self, path: str):
        if path:
            self.input.setText(path)
            self.search()

    def search(self):
        text = self.input.text()
        if not self.busy and text.strip():
            self.ask(lambda: holders.find(text))
            self.go.setEnabled(False)
            self.head.setText(T["wait"])

    def show_result(self, answer):
        self.go.setEnabled(True)
        self.answer = a = answer or holders.Answer()
        if a.problem:
            words = [T["f_" + a.problem]]
        else:
            n = len({h.process.pid for h in a.found})
            words = [T["f_found"].format(n=n) if n else T["f_none"]] + ([T["f_hidden"].format(n=a.hidden)] if a.hidden else []) + ([T["f_cut"]] if a.cut else [])
        self.head.setText("  ".join(words))
        self.table.setRowCount(0)
        self.table.setRowCount(len(a.found))
        for y, h in enumerate(a.found):
            how = ", ".join(T["f_" + w] for w in holders.ORDER if w in h.how)
            for x, text in enumerate((clean(h.process.name), str(h.process.pid), h.process.user.rsplit("\\", 1)[-1], how, clean(h.path, 400))):
                self.table.setItem(y, x, QTableWidgetItem(text))
        self.name_buttons()

    def chosen(self) -> list[sysinfo.Process]:
        rows = {i.row() for i in self.table.selectionModel().selectedRows()}
        return list({h.process.pid: h.process for y, h in enumerate(self.answer.found) if y in rows}.values())

    def name_buttons(self):
        for b in (self.stop, self.force):
            b.setEnabled(bool(self.chosen()))

    def end(self, force: bool):
        if found := self.chosen():
            self.window.end(force, found)
            A.QTimer.singleShot(1200, self, self.search)
