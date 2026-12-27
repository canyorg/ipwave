import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import time

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QMenu

from ipwave import app as A
from ipwave.i18n import LANGUAGES, T
from ipwave.net import Geo

qt = QApplication.instance() or QApplication([])


def make(tmp_path):
    return A.Panel(QSettings(str(tmp_path / "x.ini"), QSettings.Format.IniFormat), tmp_path)


def test_every_language_draws_and_is_remembered(tmp_path):
    w = make(tmp_path)
    w.set_nic("wlan0", True, "192.168.1.2")
    w.set_ip("203.0.113.1", Geo("DE", "Munich", "X"))
    w.set_ping(20, 5)
    w.toggle_details(True)
    for code in LANGUAGES:
        w.set_language(code)
        w.grab()
        menu = w.build_menu(QMenu())
        assert menu.actions()[0].text() == T["copy"]
        w.show_history()
        w._history_window.grab()
        assert make(tmp_path).cfg.value("language") == code
    T.set("en")


def test_menu_switches_language(tmp_path):
    w = make(tmp_path)
    menu = w.build_menu(QMenu())
    sub = next(a.menu() for a in menu.actions() if a.menu())
    sub.actions()[2].trigger()
    assert T.lang == "de" and w.cfg.value("language") == "de"
    T.set("en")


def test_speed_result_is_shown_and_kept_only_if_wanted(tmp_path):
    w = make(tmp_path)
    result = {"down": 93.4, "up": 40.0, "ping": 9, "loaded": 30}
    w.set_test_progress("up", 12)
    assert w.speed_text().startswith("↑ 12.0")
    w.set_test_result(result, "")
    assert "93.4" in w.speed_text() and len(w.speeds.data) == 1
    w.toggle_keep(False)
    w.set_test_result({**result, "down": 50.0}, "")
    assert "50.0" in w.speed_text() and len(w.speeds.data) == 1
    w.set_test_result(None, "failed")
    assert w.speed_text() == T["failed"]


class FakeTester:
    running = False
    starts = 0

    def start(self):
        self.starts += 1

    def stop(self):
        pass

    class _Signal:
        def connect(self, f):
            pass
    progress = done = _Signal()


GOOD = {"down": 93.4, "up": 40.0, "ping": 9, "loaded": 30}
BAD = {"down": 2.3, "up": 3.6, "ping": 19, "loaded": 754}


def daily(tmp_path, monkeypatch):
    monkeypatch.setattr(A, "metered", lambda: False)
    w = make(tmp_path)
    w.tester, w.said = FakeTester(), []
    w.alert = lambda *a, **k: w.said.append(a)
    w.set_nic("wlan0", False, "192.168.1.2")
    w.set_ip("203.0.113.1", Geo("DE", "Munich", "X"))
    return w


def test_daily_test_waits_for_a_settled_quiet_unmetered_line(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.daily_check()
    assert w.tester.starts == 0                      # just connected
    w.not_before = 0
    w.down.extend([5e6] * 62)
    w.daily_check()
    assert w.tester.starts == 0                      # somebody is downloading
    w.down.extend([0] * 62)
    monkeypatch.setattr(A, "metered", lambda: True)
    w.daily_check()
    assert w.tester.starts == 0                      # mobile data
    monkeypatch.setattr(A, "metered", lambda: False)
    w.daily_check()
    assert w.tester.starts == 1 and not w.open       # quiet: the panel does not unfold
    w.set_test_result(GOOD, "")
    assert w.said == [] and w.speeds.last["auto"]    # good: kept, nobody disturbed
    w.not_before = 0
    w.daily_check()
    assert w.tester.starts == 1                      # done for today
    again = daily(tmp_path, monkeypatch)
    again.not_before = 0
    again.daily_check()
    assert again.tester.starts == 0                  # also after a restart


def test_slow_result_is_confirmed_before_the_alert(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.not_before = 0
    w.daily_check()
    w.set_test_result(BAD, "")
    assert w.said == [] and w.recheck and w.not_before > time.monotonic() + 100
    w.not_before = 0
    w.daily_check()
    assert w.tester.starts == 2
    w.set_test_result(BAD, "")
    assert len(w.said) == 1 and w.said[0][0] == T["slow_title"] and not w.daily_due()
    for code in LANGUAGES:
        w.set_language(code)
        w.show_report()
        assert T["t_other"] in w._report_window.text
        w._report_window.grab()
    T.set("en")


def test_daily_failure_retries_and_switch_off(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.not_before = 0
    w.daily_check()
    w.set_test_result(None, "failed")
    assert w.said == [] and w.test_note == "" and w.daily_due() and w.not_before > time.monotonic()
    w.toggle_daily(False)
    w.not_before = 0
    w.daily_check()
    assert w.tester.starts == 1


def test_manual_test_never_alerts(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.start_speed_test()
    w.set_test_result(BAD, "")
    assert w.said == [] and w.open and w.report.slow
    w._history_window = None
    w.show_history()
    w._history_window.clear()
    assert not w.report.problems
