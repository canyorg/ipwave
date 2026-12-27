import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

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
