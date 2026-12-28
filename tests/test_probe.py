import struct
from datetime import datetime

from ipwave import probe, store
from ipwave.net import Geo


def test_vpn_names(tmp_path):
    for nic in ("wg0-mullvad", "tun0", "Mullvad", "ProtonVPN", "nordlynx", "nordtun"):
        assert probe.is_vpn(nic) is True
    assert probe.is_vpn(None) is None


def test_vpn_by_kernel_type(tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "LINUX", True)
    monkeypatch.setattr(probe, "WIN", False)
    for name, text in (("office", "DEVTYPE=wireguard\n"), ("wlp0s20f3", "DEVTYPE=wlan\n")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "uevent").write_text(text)
    for name, kind in (("acme0", "65534"), ("wwan0", "65534"), ("enp3s0", "1")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "type").write_text(kind + "\n")
    assert probe.is_vpn("acme0", sysfs=str(tmp_path)) is True
    assert probe.is_vpn("wwan0", sysfs=str(tmp_path)) is False
    assert probe.is_vpn("enp3s0", sysfs=str(tmp_path)) is False
    assert probe.is_vpn("office", sysfs=str(tmp_path)) is True
    assert probe.is_vpn("wlp0s20f3", sysfs=str(tmp_path)) is False


def test_guard_reports_drop_even_through_offline():
    g = probe.VpnGuard()
    assert [g.update(x) for x in (False, True, None, True, None, False, False)] == \
        [None, "up", None, None, None, "down", None]


def test_ping_summary():
    s = probe.PingStats(size=10)
    assert s.summary() == (None, 0)
    for x in (10, 11, None, 200, 12):
        s.add(x)
    assert s.summary() == (12, 20)
    for _ in range(10):
        s.add(None)
    assert s.summary() == (None, 100)


def reply(qid, strings, flags=0x8180):
    q = probe.dns_query(probe.WHOAMI, qid)
    data = b"".join(bytes([len(x)]) + x for x in strings)
    return (struct.pack("!6H", qid, flags, 1, 1, 0, 0) + q[12:]
            + b"\xc0\x0c" + struct.pack("!2HIH", 16, 1, 20, len(data)) + data)


def test_dns_reply():
    good = reply(7, [b"ns", b"74.125.92.123"])
    assert probe.resolver_from_txt(probe.parse_txt(good, 7)) == "74.125.92.123"
    assert probe.parse_txt(good, 8) == []                     # someone else's answer
    assert probe.parse_txt(reply(7, [b"ns", b"1.1.1.1"], 0x8183), 7) == []   # NXDOMAIN
    for cut in range(len(good)):
        probe.parse_txt(good[:cut], 7)                        # damaged packets never raise
    assert probe.resolver_from_txt([["ns", "<b>"], ["ecs", "1.2.3.0/24/0"]]) is None


def test_leak_verdict():
    assert probe.leak_verdict(False, "Telekom", "Telekom", "") == "info"
    assert probe.leak_verdict(True, "Mullvad", "Mullvad", "Telekom") == "ok"
    assert probe.leak_verdict(True, "Telekom", "Mullvad", "Telekom") == "leak"
    assert probe.leak_verdict(True, "Google", "Mullvad", "Telekom") == "check"


SS = ('ESTAB 0 0 10.0.0.5:4000 1.2.3.4:443 users:(("firefox",pid=9,fd=5)) cubic bytes_sent:90 bytes_acked:{a} bytes_received:{b} segs\n'
      'ESTAB 0 0 10.0.0.5:4001 1.2.3.4:443 users:(("git",pid=8,fd=5)) cubic bytes_acked:10 bytes_received:{c}\n'
      'ESTAB 0 0 127.0.0.1:1 127.0.0.1:2 users:(("db",pid=7,fd=5)) cubic bytes_acked:999999 bytes_received:999999\n')


def test_top_app():
    now = [0.0]
    t = probe.TopApp(clock=lambda: now[0])
    assert t._linux(SS.format(a=100, b=5_000_000, c=0)) is None      # only a baseline
    now[0] = 2.0
    assert t._linux(SS.format(a=100, b=5_001_000, c=8000)) == ("git", "rate", 4000)
    now[0] = 4.0
    assert t._linux(SS.format(a=100, b=5_001_000, c=8000)) is None


def test_closed_socket_keeps_its_app():
    now = [0.0]
    t = probe.TopApp(clock=lambda: now[0])
    line = "{} 0 0 10.0.0.5:4000 1.2.3.4:443 {}cubic bytes_acked:{} bytes_received:0\n"
    t._linux(line.format("ESTAB", 'users:(("ipwave",pid=9,fd=5)) ', 1000))
    for n in (3000, 5000):
        now[0] += 2
        assert t._linux(line.format("FIN-WAIT-1", "", n)) == ("ipwave", "rate", 1000)


def test_wifi_names():
    assert probe.parse_nmcli("no:Other\nyes:My\\:Net\n") == "My:Net"
    assert probe.parse_netsh("  Name  : Wi-Fi\n  SSID                   : Home 5G\n  BSSID : aa:bb\n") == "Home 5G"
    assert probe.parse_netsh("") == ""


def test_history(tmp_path):
    h, t = store.History(tmp_path), datetime(2026, 12, 27, 4, 30)
    assert h.record("203.0.113.1", None, False, t)
    assert h.record("203.0.113.1", Geo("DE", "Munich", "X"), False, t)       # completed
    assert not h.record("203.0.113.1", Geo("DE", "Munich", "X"), False, t)
    assert h.record("203.0.113.2", Geo("SE", "Malmö", "Y"), True, t)
    again = store.History(tmp_path)
    assert [(e["ip"], e["country"], e["vpn"]) for e in again.data] == \
        [("203.0.113.1", "DE", False), ("203.0.113.2", "SE", True)]
    again.clear()
    assert store.History(tmp_path).data == []


def test_broken_file_starts_empty(tmp_path):
    (tmp_path / "history.json").write_text("{oops")
    (tmp_path / "usage.json").write_text("[]")
    assert store.History(tmp_path).data == [] and store.Usage(tmp_path).data == {}


def test_usage(tmp_path):
    u = store.Usage(tmp_path)
    u.add(100, 20, datetime(2026, 11, 30))
    u.add(100, 20, datetime(2026, 12, 26))
    u.add(5, 5, datetime(2026, 12, 27))
    assert u.totals(datetime(2026, 12, 27)) == (10, 130)
    u.save()
    assert store.Usage(tmp_path).totals(datetime(2026, 12, 27)) == (10, 130)


def test_live_calls_do_not_raise():
    probe.wifi_name()
    probe.lan_ip("10.0.0.1", True)
    probe.TopApp().sample()
