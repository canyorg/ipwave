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


def test_vpn_reconnect_is_quiet_but_a_real_drop_is_not(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.set_nic("nordlynx", True, "192.168.1.2")
    w.set_nic("wlan0", False, "192.168.1.2")
    assert w.said == [] and w._drop.isActive() and w.vpn is False    # the light is red at once
    w.set_nic("nordtun", True, "192.168.1.2")
    assert w.said == [] and not w._drop.isActive()                   # only reconnected
    w.set_nic("wlan0", False, "192.168.1.2")
    w.vpn_dropped()
    assert [x[0] for x in w.said] == [T["vpn_down"]]
    w.set_nic("nordtun", True, "192.168.1.2")
    assert [x[0] for x in w.said] == [T["vpn_down"], T["vpn_up"]]


def test_drop_while_offline_waits(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.set_nic("nordlynx", True, None)
    w.set_nic("wlan0", False, None)
    w.set_nic(None, None, None)
    w.vpn_dropped()
    assert w.said == [] and w._drop.isActive()


def test_old_address_disappears_when_the_network_changes(tmp_path, monkeypatch):
    w = daily(tmp_path, monkeypatch)
    w.set_nic("nordlynx", True, "192.168.1.2")
    assert w.addr is None and w.place_text() == T["wait"]
    w.set_ip("203.0.113.9", Geo("DE", "X", "VPN Ltd"))
    w.set_nic("nordlynx", True, "192.168.1.2")                       # refreshed by hand
    assert w.addr == "203.0.113.9"


def test_watcher_sees_vpn_while_lookups_hang(monkeypatch):
    now = {"nic": "nordlynx", "number": 7}
    ips = {"nordlynx": "10.5.0.2", "wlan0": "192.168.0.114"}
    monkeypatch.setattr(A, "LOCAL_EVERY", 0.05)
    monkeypatch.setattr(A.net, "local_ip", lambda: ips[now["nic"]])
    monkeypatch.setattr(A.net, "active_nic", lambda ip: now["nic"])
    monkeypatch.setattr(A.socket, "if_nametoindex", lambda n: now["number"])
    monkeypatch.setattr(A.probe, "is_vpn", lambda n, ip=None: n != "wlan0")
    monkeypatch.setattr(A.probe, "lan_ip", lambda *a: None)
    monkeypatch.setattr(A.probe, "wifi_name", lambda: "")
    monkeypatch.setattr(A.probe, "real_resolver", lambda s: None)
    monkeypatch.setattr(A.net, "dns_servers", lambda ip: [])
    monkeypatch.setattr(A.net.GeoLookup, "__call__", lambda self, ip: Geo("DE", "X", ip))

    def public_ip():
        if now["nic"] == "wlan0":
            time.sleep(1.5)          # hangs, and is answered over the next route
        return f"203.0.113.{now['number']}"
    monkeypatch.setattr(A.net, "public_ip", public_ip)
    w, seen, ips_seen = A.Watcher(), [], []
    w.adapter.connect(lambda nic, vpn, lan: seen.append(vpn))
    w.ip.connect(lambda ip, geo: ips_seen.append(ip))

    def spin(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            qt.processEvents()
            time.sleep(0.01)
    w.start()
    spin(0.4)
    now.update(nic="wlan0", number=2)
    spin(0.3)
    now.update(nic="nordlynx", number=8)        # same name and address, new adapter
    spin(0.3)
    assert seen == [True, False, True]          # although the lookup still hangs
    spin(1.6)
    assert ips_seen == ["203.0.113.7", "203.0.113.8"]
    now.update(number=9)                        # another server in the same tunnel setup
    spin(0.4)
    assert ips_seen[-1] == "203.0.113.9"
    w.stop()
