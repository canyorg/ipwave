"""The week on one page: computer, internet, security"""
from __future__ import annotations

import html
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QHBoxLayout, QTextBrowser, QVBoxLayout

from . import app as A
from . import diskhealth, health, net, speed, store, traffic
from .i18n import T
from .machinepages import STATES, days_text
from .powerpage import button
from .qsafe import QMessageBox
from .reports import FAN, HEAT, LOAD, MEMORY, fan_text, hours

WEEK = 7 * 86400


def collect(w: A.Panel, now: float | None = None) -> dict:
    """{"title", "notice": [texts], "parts": [(heading, [(name, value)])]}; all plain text"""
    now = now or time.time()
    first = now - WEEK
    day = datetime.fromtimestamp
    notice, computer, online, safe = [], [], [], []

    logs = ((T["y_heat"], w.heat_log, HEAT), (T["c_use"], w.load_log, LOAD), (T["ram_report"], w.memory_log, MEMORY), (T["fan_report"], w.fan_log, FAN))
    for i, (name, log, scale) in enumerate(logs):
        both, _ = log.report(14, 86400)
        total, _ = log.report(7, 3600)
        if log is w.load_log and total.seconds:
            computer.insert(0, (T["y_was_on"], hours(total.seconds / 3600)))
        if not total.seconds:
            continue
        unit = fan_text if scale is FAN else lambda v, scale=scale: scale.unit(round(v))
        text = T["y_line"].format(mean=unit(total.mean), high=unit(total.high))
        before = both.seconds - total.seconds
        if before > 3600:
            text += f" ({T['y_before'].format(mean=unit(max(0, (both.degrees - total.degrees) / before)))})"
        computer.append((name, text))
        if scale is HEAT and sum(total.spent[-2:]) / total.seconds > 0.1:
            notice.append(T["t_toohot"])
        if scale is MEMORY and total.spent[-1] / total.seconds > 0.15:
            notice.append(T["ram_full"])
    top = w.program_log.report(first, now)[:5]
    if top:
        computer.append((T["top_all"], ", ".join(f"{n} {T.percent(round(cpu, 1))}" for n, cpu, _ in top)))
    for d in w.drives:
        if d.state in (diskhealth.BAD, diskhealth.WEAR):
            notice.append(T["y_disk"].format(name=d.name, state=T[STATES[d.state][0]]))
    for mount in w.disk_log.data:
        rate = w.disk_log.rate(mount)
        if rate and rate[1] is not None and rate[1] < 60:
            notice.append(T["y_full"].format(name=mount, days=days_text(rate[1])))

    rows = w.traffic_log.report(7, "ip", w.countries.code)
    if rows:
        online.append((T["y_data"], f"↓ {net.human_size(sum(r.down for _, r in rows))}  ↑ {net.human_size(sum(r.up for _, r in rows))}"))
        sites: dict[str, float] = {}
        for ip, r in rows:
            if ip not in (traffic.OTHER, traffic.REST):
                name = traffic.largest(r.sites)[0] or w.names.owner(ip) or ip
                sites[name] = sites.get(name, 0) + r.total
        online.append((T["y_sites"], ", ".join(f"{n} {net.human_size(v)}" for n, v in sorted(sites.items(), key=lambda x: -x[1])[:5])))
    tests = [e for e in w.speeds.data if store.is_time(e.get("time")) and datetime.fromisoformat(e["time"]).timestamp() > first and e.get("down")]
    if tests:
        online.append((T["y_speed"], T["y_speed_line"].format(n=len(tests), down=speed.human_mbps(sum(e["down"] for e in tests) / len(tests)),
                                                              up=speed.human_mbps(sum(e.get("up") or 0 for e in tests) / len(tests)), unit=T["mbps"])))

    points = health.score(w.health) if w.health else None
    if points is not None:
        safe.append((T["y_score"], f"{points}/100"))
        if points < 55:
            notice.append(f"{T['y_score']}: {points}/100")
    fresh = [e for e in w.programs.entries() if e["first"] > max(first, w.programs.data["since"] + 86400)]
    if fresh:
        safe.append((T["y_programs"], ", ".join(dict.fromkeys(e["name"] for e in fresh[:12]))))
    events = [e for e in w.watch.listed("start", "usb", "camera", "mic", "login") if e["at"] > first]
    counts = {"starts": sum(e["kind"] == "start" and bool(e.get("new")) for e in events), "usb": sum(e["kind"] == "usb" and bool(e.get("new")) for e in events),
              "eyes": sum(e["kind"] in ("camera", "mic") and bool(e.get("new")) for e in events), "wrong": sum(e["what"] == "wrong" for e in events)}
    safe.append((T["y_events"], T["y_event_line"].format(**counts)))
    waiting = [e["name"] for _, e in w.watch.starts() if e.get("new")]
    if waiting:
        notice.append(f"{T['w_start_new']}: {', '.join(waiting[:5])}")
    return {"title": T["y_title"].format(first=day(first).strftime("%d.%m."), last=day(now).strftime("%d.%m.%Y")), "notice": notice,
            "parts": [(name, rows or [("", T["y_nothing"])]) for name, rows in ((T["y_computer"], computer), (T["y_net"], online), (T["y_safe"], safe))]}


def as_text(d: dict) -> str:
    out = ["SysNet Monitoring — " + d["title"], "", T["y_notice"]] + [f"  {x}" for x in d["notice"] or [T["y_calm"]]]
    for name, rows in d["parts"]:
        out += ["", name] + [f"  {a}: {b}" if a else f"  {b}" for a, b in rows]
    return "\n".join(out)


def as_html(d: dict, page=False) -> str:
    """Everything that comes from outside is escaped; the page loads nothing."""
    e = html.escape
    color = A.WARN.name() if d["notice"] else A.GOOD.name()
    body = f"<h2>{e(d['title'])}</h2><h3 style='color:{color}'>{e(T['y_notice'])}</h3><ul>" + "".join(f"<li>{e(x)}</li>" for x in d["notice"] or [T["y_calm"]]) + "</ul>"
    for name, rows in d["parts"]:
        body += f"<h3>{e(name)}</h3><table cellpadding='4'>" + "".join(
            f"<tr><td style='color:#8b97a8'>{e(a)}</td><td>{e(b)}</td></tr>" if a else f"<tr><td colspan='2'>{e(b)}</td></tr>" for a, b in rows) + "</table>"
    if not page:
        return body
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<meta name='viewport' content='width=device-width'><title>SysNet Monitoring — {e(d['title'])}</title><style>body{{background:#161b26;color:#eef2f7;"
            "font:15px/1.5 system-ui,sans-serif;max-width:820px;margin:32px auto;padding:0 16px}td{vertical-align:top}td:first-child{white-space:nowrap}</style></head>"
            f"<body>{body}<p style='color:#8b97a8'>SysNet Monitoring</p></body></html>")


class WeekWindow(QDialog):
    def __init__(self, panel: A.Panel):
        super().__init__()
        self.panel, self.data = panel, collect(panel)
        self.setWindowTitle("SysNet Monitoring — " + T["y_menu"].rstrip("…"))
        self.resize(820, 640)
        self.view = QTextBrowser()
        self.view.setOpenLinks(False)
        self.view.setHtml(as_html(self.data))
        box, row = QVBoxLayout(self), QHBoxLayout()
        box.addWidget(self.view)
        row.addWidget(button(T["y_copy"], lambda: QApplication.clipboard().setText(as_text(self.data))))
        row.addWidget(button(T["y_save"], self.save))
        row.addStretch()
        row.addWidget(button(T["close"], self.close))
        box.addLayout(row)

    def save(self):
        path, _ = QFileDialog.getSaveFileName(self, "SysNet Monitoring", str(Path.home() / f"sysnet-{datetime.now():%Y-%m-%d}.html"), "HTML (*.html)")
        if path:
            try:
                Path(path).write_text(as_html(self.data, True), encoding="utf-8")
            except OSError as e:
                QMessageBox.warning(self, "SysNet Monitoring", str(e))
