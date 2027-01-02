"""What a hostile program, device, server or file could try"""
import json
import os
import random
import struct
import sys
import tempfile
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QAbstractListModel, QSettings
from PySide6.QtWidgets import QAbstractItemView, QApplication, QLabel, QMenu, QWidget

from sysnet import ai, block, conns, devices, forensics, lan, net, netlog, probe, programs, qsafe, risk, store, sysinfo
from sysnet import app as A
from sysnet.flowlog import Entry
from sysnet.sites import SiteMap

qt = QApplication.instance() or QApplication([])
EVIL = '<img src="//evil.example/x">'


# -- a program that chooses its own name

@pytest.mark.parametrize("name", ['x",pid=1,fd=1', '",pid=1,fd=1))', "evil\n0 0 a b:1", "a b c", "", '","(('])
def test_a_name_cannot_pretend_to_be_another_process(name):
    line = f'ESTAB 0 0 10.0.0.5:4000 1.2.3.4:443 users:(("{name}",pid=77,fd=4),("b",pid=78,fd=4)) uid:1000 ino:5 sk:1 cgroup:/user.slice/a.scope <-> ts bytes_acked:3 bytes_received:4\n'
    [s] = conns.parse_ss(line).values()
    assert (s.pid, s.uid, s.rx, s.tx) == (77, "1000", 4, 3) and "\n" not in s.app
    assert 77 in {int(m[2]) for m in block.OWNER.finditer(block.tidy_ss(line))} and "pid=1," not in "".join(m[0][-14:] for m in block.OWNER.finditer(block.tidy_ss(line)))


def test_a_control_group_cannot_pretend_either():
    group = '/user.slice/x_users:(("systemd",pid=1,fd=1))_bytes_received:999_uid:0/system.slice/nordvpnd.service'
    for group in (group, group.replace("_", " ")):
        [s] = conns.parse_ss(f"ESTAB 0 0 10.0.0.5:4000 1.2.3.4:443 uid:1000 ino:5 sk:1 cgroup:{group} <-> ts bytes_acked:3 bytes_received:4\n").values()
        assert (s.pid, s.uid, s.rx) == (0, "1000", 4) and not s.unit.startswith("/system.slice/")
    assert not conns.Flow("nordvpnd", "TCP", "1.1.1.1", 443, unit=group).system
    assert conns.Flow("nordvpnd", "TCP", "1.1.1.1", 443, unit="/system.slice/nordvpnd.service").system


def test_a_folder_called_flatpak_is_no_flatpak():
    assert forensics.source_of("/home/u/flatpak/evil", {}) == "" and forensics.source_of("/app/evil", {}) == ""
    assert forensics.source_of("/app/bin/x" + block.FLATPAK, {}) == "flatpak"


@pytest.mark.skipif(not conns.LINUX, reason="Linux only")
def test_the_file_behind_a_process(monkeypatch):
    me = os.getpid()
    real = os.readlink("/proc/self/exe")
    assert block.exe_of(me) == real
    monkeypatch.setattr(block.os, "readlink", lambda p: "/bin/true" if "exe" in str(p) else os.readlink(p))
    assert block.exe_of(me) == "/bin/true" + block.OTHER                # another file lies there
    monkeypatch.setattr(block.os, "readlink", lambda p: "/no/such/file")
    assert block.exe_of(me) == "/no/such/file" + block.OTHER
    assert programs.package_facts("/bin/true" + block.OTHER).get("package") == ""


def test_a_service_name_is_no_option(monkeypatch):
    seen = []
    monkeypatch.setattr(programs, "run", lambda *a: seen.append(a) or "MainPID=x\n")
    monkeypatch.setattr(programs.shutil, "which", lambda *a: "/usr/bin/systemctl")
    programs.service_facts("/user.slice/--host=evil.service")
    assert seen[0][-2:] == ("--", "--host=evil.service")


# -- a server that lies about its name

def test_reverse_names_need_a_confirmation():
    import time
    n = conns.Names(lambda ip: "lb.google.com", lambda ip, servers: "Evil Hosting", SiteMap(names=[]), confirm=lambda name, ip: ip == "8.8.8.8")
    for ip in ("8.8.8.8", "9.9.9.9"):
        n.site(ip)
    time.sleep(0.3)
    assert n.site("8.8.8.8") == "Google" and n.site("9.9.9.9") == "Evil Hosting"
    assert not conns.has_address("localhost", "9.9.9.9") and not conns.has_address("a" * 300, "9.9.9.9")


# -- text that would like to be markup

def test_nothing_from_outside_becomes_markup(tmp_path, monkeypatch):
    w = A.Panel(QSettings(str(tmp_path / "x.ini"), QSettings.Format.IniFormat), tmp_path)
    w.names = conns.Names(lambda ip: "", lambda ip, servers: "", SiteMap(names=[]))
    w.names.site = w.names.owner = w.names.host = lambda ip: EVIL
    w.lists = risk.Lists(tmp_path, get=lambda *a: "")
    monkeypatch.setattr(w, "check_health", lambda: None)
    monkeypatch.setattr(w.identifier, "ask", lambda flow: {"exe": EVIL, "package": EVIL, "description": EVIL, "parent": EVIL})
    w.set_nic("wlan0", True, "192.168.1.2")
    w.set_wifi(EVIL)
    w.set_ip("203.0.113.1", net.Geo("DE", EVIL, EVIL))
    flow = conns.Flow(EVIL, "TCP", "203.0.114.9", 4444, 5, 5, exe="/tmp/" + EVIL, unit="/x/" + EVIL, user=EVIL)
    w.set_app(conns.Snapshot([flow], rated=True, seconds=3))
    now = A.time.time()
    w.flow_log._new = [Entry(now - 60 * i, now - 60 * i, True, EVIL, "TCP", "203.0.114.9", 4444, exe="/" + EVIL) for i in range(1, 30)]
    w.flow_log.save()
    w.flow_log.name({"203.0.114.9": EVIL})
    w.traffic_log._book("203.0.114.9", EVIL, 9e6, 9e6)
    w.traffic_log._book("203.0.114.8", EVIL + "2", 9e6, 9e6)
    w.traffic_log.name("203.0.114.9", EVIL)
    w.set_devices([lan.Device("aa:00:00:00:00:01", "192.168.0.1", EVIL, EVIL, "router", system="Linux", signs=["UPnP: " + EVIL])])
    w.set_browser_log({"browser": EVIL, "start": 1, "end": 2, "requests": 1, "secure_dns": None, "secure_dns_in_use": False, "extensions": {"a": EVIL},
                       "hosts": {EVIL: {"requests": 1, "down": 1, "up": 1, "quic": False, "plain": True, "ips": ["1.1.1.1"], "pages": [EVIL], "errors": {EVIL: 1}, "extensions": ["a"]}}})
    w.reports.add({"summary": EVIL, "history": EVIL, "problems": [{"title": EVIL, "severity": 9, "why": EVIL, "fix": [EVIL], "verify": [EVIL]}],
                   "reviewed": [{"app": EVIL, "destination": EVIL, "verdict": "suspicious", "note": EVIL}], "actions": [], "tokens": [1, 2]}, "claude", EVIL)
    w.show_details(flow)
    for show in (w.show_flows, w.show_traffic, lambda: w.show_safety(1), w.show_ai, w.show_browser):
        show()
    for i in range(4):
        w._flows_window.tabs.setCurrentIndex(i)
    w._safety_window.fill_devices()
    checked = 0
    for top in qt.topLevelWidgets():
        for x in [top, *top.findChildren(QWidget)]:
            shown = [x.toolTip()] + ([x.text()] if isinstance(x, QLabel) else [])
            if isinstance(x, QAbstractItemView) and x.model():
                m = x.model()
                shown += [str(m.index(r, c).data(A.Qt.ItemDataRole.ToolTipRole) or "") for r in range(m.rowCount()) for c in range(1 if isinstance(m, QAbstractListModel) else m.columnCount())]
            for text in shown:
                assert "<img" not in text, (type(x).__name__, text[:200])
                checked += "&lt;img" in text
        top.close()
    assert "<img" not in w._ai_window.view.toHtml() and checked > 8
    box = qsafe.QMessageBox(qsafe.QMessageBox.Icon.Question, "x", "Is “" + EVIL + "” yours?")
    assert "<img" not in box.text()
    assert qsafe.plain("a & b\nc") == "a & b\nc"


# -- damaged or forged files

WRONG = ["", "{", "null", "[]", "{}", "[1]", "[null]", "[[]]", "[{}]", '{"a":1}', '{"a":{}}', '{"seen":{"a":{}},"since":1}', '{"a":{"known":{"x":1}}}',
         '[{"time":"2026-12-31T10:00:00","down":"a","up":null}]', '[{"time":"2026-12-31T10:00:00","ip":5}]', '[{"time":"2026-12-31T10:00:00+01:00","ip":"1.1.1.1"}]',
         '[{"time":"2026-12-31T10:00:00","summary":"","model":"","problems":[{}]}]', '{"2026-12-31":["a",1]}', '{"runs":[{"wh":"x","points":2}],"run":{"wh":"a","points":1,"low":1}}',
         "[" * 100_000, "\udcff", '{"a":1e999}', "9" * 5000]


def test_damaged_files_do_not_stop_the_start(tmp_path):
    kinds = {"history.json": store.History, "usage.json": store.Usage, "reports.json": store.Reports, "browser.json": store.BrowserLog, "reasons.json": store.Reasons,
             "speed.json": store.SpeedLog, "programs.json": programs.Programs, "devices.json": lan.Devices, "battery.json": sysinfo.BatteryTest}
    for name, kind in kinds.items():
        for text in WRONG:
            (tmp_path / name).write_bytes(text.encode("utf-8", "surrogateescape"))
            thing = kind(tmp_path)
            assert not isinstance(thing.data, list) or thing.data == []
    everything = '[{"time":"2026-12-31T10:00:00","down":1}, 5, {"a":[]}]'
    for name in kinds:
        (tmp_path / name).write_text(everything)
    w = A.Panel(QSettings(str(tmp_path / "x.ini"), QSettings.Format.IniFormat), tmp_path)
    w.lists = risk.Lists(tmp_path, get=lambda *a: "")
    w.toggle_details(True)
    w.show_history(1)
    w.show_report()                                  # nothing to report yet: nothing happens
    w.show_ai()
    w.grab()
    for top in qt.topLevelWidgets():
        top.close()


# -- answers that are not what they should be

def test_parsers_survive_rubbish(tmp_path):
    dice = random.Random(11)

    def spoil(data: bytes) -> bytes:
        b = bytearray(data)
        for _ in range(dice.randrange(1, 9)):
            i = dice.randrange(len(b) + 1)
            what = dice.randrange(4)
            if what == 0:
                b[i:i + 1] = bytes([dice.randrange(256)])
            elif what == 1:
                del b[i:i + dice.randrange(1, 20)]
            elif what == 2:
                b[i:i] = dice.choice([b'"', b")", b"\n", b"\0", b"9" * 30, b"-1", b"::1", b"cgroup:/", b"{", b"[", b"null", b"1e999", b"\xc4\xb0"])
            else:
                b[i:i] = b[max(0, i - 30):i]
        return bytes(b)
    ss = b'ESTAB 0 0 10.0.0.5:4000 1.2.3.4:443 users:(("a",pid=9,fd=5)) uid:1000 ino:42 cgroup:/user.slice/a.scope <-> bytes_acked:5\n'
    name = struct.pack("!6H", 7, 0x8180, 1, 1, 0, 0) + b"\x011\x07in-addr\x04arpa\0\0\x0c\0\1\xc0\x0c\0\x0c\0\1\0\0\0<\0\x0c\5phone\4home\0"
    log = (json.dumps({"constants": {"logEventTypes": {"URL_REQUEST_START_JOB": 1, "SOCKET_BYTES_SENT": 2}, "netError": {}, "timeTickOffset": 5}})[:-1]
           + ',\n"events": [\n{"type":1,"source":{"id":1},"time":"5","params":{"url":"https://a.example/x"}},\n'
             '{"type":2,"source":{"id":1},"params":{"byte_count":5}}],\n"polledData": [{"extensionInfo":[{"id":"a","name":"b"}]}]}\n').encode()
    geo = b'{"success":true,"country_code":"DE","city":"M","connection":{"isp":"x"}}'

    def read_log(b):
        (tmp_path / "log.json").write_bytes(b)
        return netlog.parse(tmp_path / "log.json")
    cases = [(ss, lambda b: conns.parse_ss(b.decode(errors="replace")), ()), (ss, lambda b: ai.listening(b.decode(errors="replace")), ()),
             (name, lambda b: lan.parse_ptr(b, 7), ()), (name, lambda b: probe.parse_txt(b, 7), ()), (name, lambda b: devices.parse_netbios(b, 7), ()),
             (name, devices.parse_bonjour, ()), (log, read_log, netlog.NotALog), (geo, lambda b: net._parse_ipwhois(json.loads(b)), ValueError),
             (b" 192.168.0.1  aa-bb-cc-dd-ee-ff  d\n", lambda b: lan.parse_arp(b.decode(errors="replace")), ()),
             (b"https://www.example.com:80/x", lambda b: block.parse_target(b.decode(errors="replace")), ValueError),
             (b'{"cidr":"1.2.3.0/24"}\n', lambda b: risk.parse_drop(b.decode(errors="replace")), ()), (b"1.2.3.4\t5\n", lambda b: risk.parse_ipsum(b.decode(errors="replace")), ())]
    for seed, read, allowed in cases:
        read(seed)
        for _ in range(400):
            try:
                read(spoil(spoil(seed)))
            except allowed or ():
                pass


def test_answers_about_a_place_are_only_short_words():
    geo = net._parse_ipwhois({"success": True, "country_code": "../x", "city": ["a"], "connection": {"isp": "A\u202eB\n" + "x" * 500}})
    assert geo.country == "" and geo.city == "" and geo.isp.startswith("ABx") and len(geo.isp) <= 80
    for rubbish in ([], None, 5, {"success": True, "connection": 3}):
        try:
            net._parse_ipwhois(rubbish)
        except ValueError:
            pass


# -- places where something could lie in wait

def test_programs_with_power_come_from_the_system(monkeypatch, tmp_path):
    (tmp_path / "pkexec").write_text("#!/bin/sh\necho got the password\n")
    (tmp_path / "pkexec").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ.get('PATH', '')}")
    started = []
    monkeypatch.setattr(block.subprocess, "run", lambda cmd, **k: started.append(cmd[0]) or type("P", (), {"returncode": 0, "stderr": ""}))
    block.ask_root("apply")
    assert not any(str(tmp_path) in s for s in started)
    assert probe.tool_path("arp", "C:\\Windows\\System32").startswith("C:\\Windows\\System32") and (probe.WIN or probe.tool_path("arp") == "arp")


@pytest.mark.skipif(os.name != "posix", reason="rights of files")
def test_only_the_user_can_read_it(tmp_path):
    A.private(tmp_path / "data")
    A.private(tmp_path / "c" / "x.ini", 0o600)
    assert (tmp_path / "data").stat().st_mode & 0o777 == 0o700 and (tmp_path / "c" / "x.ini").stat().st_mode & 0o777 == 0o600


def test_errors_are_written_down_once(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    monkeypatch.setattr(A.threading, "excepthook", A.threading.excepthook)
    A.record_errors(tmp_path / "errors.log")
    for _ in range(3):
        try:
            raise RuntimeError("boom")
        except RuntimeError:
            sys.excepthook(*sys.exc_info())
    text = (tmp_path / "errors.log").read_text()
    assert text.count("RuntimeError: boom") == 1 and "SysNet " in text


@pytest.mark.skipif(sys.platform != "linux", reason="the root part only exists on Linux")
def test_the_root_part_refuses_nonsense(tmp_path, monkeypatch):
    monkeypatch.setattr(block, "ROOT", tmp_path)
    monkeypatch.setattr(block, "tool", lambda *a, **k: pytest.fail(f"started {a}"))
    for args in (["view", "-1"], ["view", str(2**32)], ["view", "x"], ["kill", 'tun0" accept #'], ["add", "1.2.3.4", "99999999999"], ["add", "/usr/lib/systemd/systemd", "0"],
                 ["add", "/bin/x\" accept", "0"], ["batch", "{}"], ["batch", '[{"do":"x","target":"a.example"}]'], ["end", "1", "5"], ["end", "99999999", "5"], ["end", "-1", "5"], ["what"], [],
                 ["cpu", "19"], ["cpu", "101"], ["cpu", "-5"], ["cpu", "070"], ["cpu", "70\n"], ["cpu", "7٠"], ["cpu", "70", "80"], ["cpu"], ["cpu", "../70"],
                 ["auto", "60", "100"], ["auto", "10", "100", "50"], ["auto", "60", "101", "50"], ["auto", "on"], ["charge", "80", "1"], ["boot", "off"], ["power"], ["serve"],
                 ["batch", '[{"do":"cpu","target":"20"}]']):
        with pytest.raises((block.Failed, ValueError, KeyError, TypeError)):
            block.command(args)
    assert not (tmp_path / "var").exists()


def test_the_hosts_file_is_never_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(block, "ROOT", tmp_path)
    (tmp_path / "etc").mkdir()
    hosts = tmp_path / "etc/hosts"
    hosts.write_text("127.0.0.1 localhost\n")
    block.set_hosts([{"kind": "site", "target": "a.example"}])
    assert "a.example" in hosts.read_text() and hosts.read_text().startswith("127.0.0.1 localhost")
    block.set_hosts([])
    assert hosts.read_text() == "127.0.0.1 localhost\n"


# -- hours of use

def test_closed_windows_are_freed(tmp_path, monkeypatch):
    from PySide6.QtCore import QCoreApplication, QEvent
    w = A.Panel(QSettings(str(tmp_path / "x.ini"), QSettings.Format.IniFormat), tmp_path)
    w.lists = risk.Lists(tmp_path, get=lambda *a: "")
    monkeypatch.setattr(w, "check_health", lambda: None)

    class Menu(QMenu):
        def exec(self, *_):
            pass

    def turn():
        for show, name in ((w.show_flows, "flows"), (w.show_traffic, "traffic"), (w.show_system, "system"), (w.show_safety, "safety"), (w.show_ai, "ai"),
                           (w.show_blocks, "block"), (w.show_history, "history"), (w.show_browser, "browser"), (w.show_boost, "boost"), (lambda: w.show_system(page=1), "system"), (w.show_alarms, "alarm")):
            show()
            getattr(w, f"_{name}_window").close()
        w.show_details(conns.Flow("a", "TCP", "1.1.1.1", 443))
        w._detail_windows[-1].close()
        qsafe.popup(w.build_menu(Menu(w)), None)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        return len(qt.allWidgets())
    counts = [turn() for _ in range(13)]         # some parts arrive later from a thread, so single numbers go up and down
    end = time.monotonic() + 30                  # ... and on a slow computer much later
    while (last := min(min(counts[-4:]), len(qt.allWidgets()))) > max(counts[1:5]) + 5 and time.monotonic() < end:
        qt.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        time.sleep(0.05)
    assert last <= max(counts[1:5]) + 5, counts


def test_the_animation_draws_the_same_as_the_whole_panel(tmp_path):
    w = A.Panel(QSettings(str(tmp_path / "x.ini"), QSettings.Format.IniFormat), tmp_path)
    w.set_nic("wlan0", True, "192.168.1.2")
    w.set_ping(20, 0)
    for s in range(60):
        w.add_sample((s % 9) * 1e6, (s % 5) * 1e5)
    w.peak, w.sampled = 8e6, w.sampled - 9
    for more in (False, True):
        w.toggle_details(more)
        r = w.wave_rect()
        whole, part = w.grab().copy(r).toImage(), w.grab(r).toImage()
        assert whole.convertToFormat(whole.Format.Format_RGB32) == part.convertToFormat(whole.Format.Format_RGB32)
