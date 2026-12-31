import json
import os
import random
import sys
import threading

import pytest

from sysnet import beacon, block, conns, devices, flowlog
from sysnet.conns import Flow, Link, Snapshot
from sysnet.flowlog import Entry, FlowLog


class Clock:
    now = 1_800_000_000.0

    def __call__(self):
        return self.now


def make(tmp_path, own=lambda port: False):
    clock = Clock()
    return FlowLog(tmp_path, clock, own), clock


def look(log, clock, links=(), closed=(), started=None, step=10):
    clock.now += step
    log.add(Snapshot(links=list(links), closed=list(closed), started=started or {}))


def tcp(n, down, up, app="curl", ip="1.2.3.4", **more):
    return Link(f"10.0.0.5:{4000 + n} {ip}:443", Flow(app, "TCP", ip, 443, exe="/usr/bin/" + app if app else "", **more), down, up)


def test_a_connection_from_begin_to_end(tmp_path):
    log, clock = make(tmp_path)
    look(log, clock, [tcp(1, 50, 5)])                        # open before anybody looked
    look(log, clock, [tcp(1, 50, 5), tcp(2, 100, 10)])
    begin = clock.now
    look(log, clock, [tcp(1, 50, 5), tcp(2, 400, 10)])
    for _ in range(4):
        look(log, clock, [tcp(1, 50, 5), tcp(2, 400, 10)])
    look(log, clock, [tcp(1, 50, 5), tcp(2, 900, 20)])       # it speaks after a silence
    log.save()
    look(log, clock, [tcp(1, 50, 5)])
    log.save()
    second, first = log.entries()
    assert (second.start, second.seconds, second.down, second.up, second.sure, second.beats) == (begin, 60, 900, 20, True, [60])
    assert not first.sure and first.app == "curl" and first.exe == "/usr/bin/curl"
    assert log.count() == (2, 950, 25, first.start)
    if os.name == "posix":
        assert log.path.stat().st_mode & 0o777 == 0o600


def test_short_ones_are_found_after_their_end(tmp_path):
    log, clock = make(tmp_path, own=lambda port: port == 4009)
    look(log, clock, [tcp(1, 1, 1)], [("10.0.0.5:4005 9.9.9.9:443", "9.9.9.9", 443, "", 30)])      # too old to tell
    gone = [("10.0.0.5:4007 1.2.3.4:443", "1.2.3.4", 443, "", 4), ("10.0.0.5:4009 1.2.3.4:443", "1.2.3.4", 443, "", 2),
            ("10.0.0.5:4005 9.9.9.9:443", "9.9.9.9", 443, "", 40)]
    look(log, clock, [tcp(1, 1, 1)], gone)
    look(log, clock, [tcp(1, 1, 1)], gone)
    log.save()
    mine, other, _ = log.entries()
    assert (mine.app, mine.guess, mine.start) == (flowlog.OWN, False, int(clock.now - 12))
    assert (other.app, other.guess, other.brief) == ("curl", True, True)


def test_the_firewall_knows_the_rest(tmp_path):
    log, clock = make(tmp_path)
    place = ("5.6.7.8", 443)
    look(log, clock)
    look(log, clock, started={place: 1})                     # nobody saw it
    seen = clock.now
    look(log, clock, [tcp(1, 1, 1)], started={("1.2.3.4", 443): 1})
    look(log, clock, [tcp(1, 1, 1)], started={("1.2.3.4", 443): 1})      # begins between the list and the counter …
    look(log, clock, [tcp(1, 1, 1), tcp(2, 1, 1)])                       # … and is in the list one look later
    dead = Link("10.0.0.5:4100 5.6.7.8:443", Flow("bot", "TCP", *place), 0, 0, True)
    look(log, clock, [tcp(1, 1, 1), dead], started={place: 1})
    look(log, clock, [tcp(1, 1, 1), dead], started={place: 3})           # it only knocks again
    look(log, clock, [tcp(1, 1, 1), dead])
    log.save()
    assert log.count(text="5.6.7.8")[0] == 2 and log.count(text="1.2.3.4")[0] == 2
    hidden = log.entries(text="5.6.7.8")[-1]
    assert hidden.brief and hidden.start == seen and hidden.app == ""


def test_after_a_sleep_nobody_knows_when(tmp_path):
    log, clock = make(tmp_path)
    look(log, clock)
    look(log, clock, [tcp(1, 1, 1)], started={("5.6.7.8", 443): 9}, step=3600)
    look(log, clock, [tcp(1, 1, 1)])
    log.save()
    assert [e.sure for e in log.entries()] == [False]


def test_udp_ends_with_silence(tmp_path):
    log, clock = make(tmp_path)

    def udp(v):
        return Link("udp brave 1.1.1.1 443", Flow("brave", "UDP", "1.1.1.1", 443), v, v)
    look(log, clock)
    for v in (0, 5, 5, 0, 0, 0, 5, *[0] * 11, 7):
        look(log, clock, [udp(v)])
    log.save()
    late, early = log.entries()
    assert (early.down, early.beats, early.seconds) == (15, [50], 50) and late.down == 7


def test_names_search_top_and_clear(tmp_path):
    log, clock = make(tmp_path)
    look(log, clock)
    look(log, clock, [tcp(1, 1, 1), tcp(2, 5, 5), tcp(3, 9, 9, "my_app", "8.8.8.8"), tcp(4, 1, 1, "x", "192.168.0.9", beside="lan")])
    log.save()
    assert set(log.nameless()) == {"1.2.3.4", "8.8.8.8", "192.168.0.9"}
    log.name({"1.2.3.4": "example.com"})
    top = log.top("site")
    assert [(r["key"], r["count"], r["apps"]) for r in top] == [("example.com", 2, ["curl"]), ("8.8.8.8", 1, ["my_app"])]
    assert [r["ip"] for r in log.top("ip")] == ["1.2.3.4", "8.8.8.8"]
    assert log.count(text="example curl")[0] == 2 and log.count(text="my_app")[0] == 1
    assert log.count(text="m%app")[0] == 0 and log.count(text="' OR 1=1 --")[0] == 0
    assert len(log.entries(most=1)) == 1 and log.count(since=clock.now + 1)[0] == 0
    log.name({"8.8.8.8": "LAN"})
    assert [r["key"] for r in log.top("site")] == ["example.com"]
    record = flowlog.as_record(log.entries(text="example")[0], country="DE")
    assert json.loads(json.dumps(record))["site"] == "example.com" and record["start"][-6] in "+-"
    log.clear()
    assert log.count()[0] == 0 and log.entries() == []


def test_a_broken_file_harms_nobody(tmp_path):
    log, clock = make(tmp_path)
    log.path.write_bytes(b"this is no database, but it is long enough to look like one" * 40)
    look(log, clock)
    look(log, clock, [tcp(1, 1, 1)])
    log.save()
    assert log.entries() == [] and log.count()[0] == 0
    log.save()                                               # the damaged file was put aside
    assert log.count()[0] == 1 and log.path.with_suffix(".broken").exists()
    log.clear()
    assert not list(tmp_path.glob("connections*"))
    look(log, clock, [tcp(1, 1, 1)])
    log.save()
    assert log.count()[0] == 1


def test_old_entries_go(tmp_path):
    log, clock = make(tmp_path)
    look(log, clock, [tcp(1, 1, 1)])
    log.save()
    look(log, clock, [tcp(2, 1, 1)], step=100 * 86400)
    log.save()
    assert log.count()[0] == 1


# -- rhythm

def entry(start, app="x", ip="203.0.114.9", port=443, **more):
    return Entry(start, start, True, app, "TCP", ip, port, **more)


def test_a_beacon_is_found_and_a_person_is_not():
    dice = random.Random(3)
    t, visits = 0.0, []
    for _ in range(60):
        t += dice.expovariate(1 / 60)
        visits.append(entry(t, "firefox", "142.250.1.1"))
    calls = [entry(60 * i + dice.uniform(-4, 4), "bot") for i in range(30) if i not in (7, 19)]
    steady = beacon.find(visits + calls)
    assert [(r.app, r.host, r.open) for r in steady] == [("bot", "203.0.114.9", False)]
    assert 57 <= steady[0].interval <= 63 and steady[0].tight


def test_wide_jitter_needs_more_contacts():
    dice, t, calls = random.Random(5), 0.0, []
    for _ in range(80):
        t += 300 * dice.uniform(0.5, 1)
        calls.append(t)
    assert beacon.rhythm(calls, beacon.SHORTEST) and not beacon.rhythm(calls[:15], beacon.SHORTEST)


def test_signals_in_open_connections_and_changing_addresses():
    long = Entry(0, 3600, False, "chat", "TCP", "9.9.9.9", 443, beats=[60 * i for i in range(1, 50)])
    [r] = beacon.find([long])
    assert r.open and r.interval == 60
    moving = [entry(120 * i, "bot", f"203.0.114.{i % 5}", site="evil.example") for i in range(20)]
    [r] = beacon.find(moving)
    assert r.host == "evil.example" and len(r.ips) == 5
    nameless = [entry(120 * i, "bot" if i % 2 else "") for i in range(20)]       # half of them too short to see the program
    [r] = beacon.find(nameless)
    assert r.app == "bot" and len(r.times) == 20


def test_judgement():
    [r] = beacon.find([entry(60 * i, port=8885) for i in range(20)])

    def say(value=1, package="bash", site=True, **change):
        for k, v in change.items():
            setattr(r.entry if k in ("way", "ip") else r, k, v)
        r.why = []
        return beacon.judge(r, value, package, site).verdict
    assert say() == "odd" and "b_port" in r.why
    assert say(port=443) == "fine" and say(package=None) == "fine" and say(value=None) == "fine"
    assert say(package="") == "odd" and say(package="", site=False) == "bad" and say(value=9) == "bad"
    assert say(way="lan", package="", site=False) == "fine" and say(way="lan", value=9) == "bad"
    assert say(way="", port=8885, ip="192.168.0.9") == "fine"
    r.entry.ip = "203.0.114.9"
    assert say(way="", port=123, site=False) == "fine" and say(port=443, app=flowlog.OWN, package="", site=False) == "fine"


# -- where the numbers come from

def test_closed_connections_are_read():
    text = ("0      0      10.0.0.5:4000   1.2.3.4:443   timer:(timewait,45sec,0)\n"
            "0      0      10.0.0.5:4001   1.2.3.4:443   timer:(timewait,1min,0)\n"
            "0      0      127.0.0.1:4002  127.0.0.1:80  timer:(timewait,5sec,0)\n"
            "0 0 [::ffff:10.0.0.5]:4003 [::ffff:1.2.3.4]:80 timer:(timewait,420ms,0)\n")
    assert list(conns.parse_closed(text).values()) == [15, 0, 60]


def test_links_ways_and_begun_connections():
    now = [0.0]
    c = conns.Connections(clock=lambda: now[0])
    line = ('ESTAB 0 0 192.168.0.5:4000 9.9.9.9:443 ino:1 cgroup:/system.slice/vpn.service <-> cubic bytes_acked:{0} bytes_received:{0}\n'
            'SYN-SENT 0 1 10.8.0.2:4001 5.6.7.8:443 users:(("bot",pid=9,fd=5))\n')
    closed = ("0 0 192.168.0.5:4003 192.168.0.1:80 timer:(timewait,50sec,0)\n0 0 192.168.0.5:4004 8.8.8.8:80 timer:(timewait,50sec,0)\n"
              "0 0 192.168.0.5:4005 9.9.9.9:443 timer:(timewait,50sec,0)\n0 0 10.8.0.2:4006 8.8.8.8:80 timer:(timewait,50sec,0)\n")
    view = {"counts": {}, "syns": {"tun0 5.6.7.8 443": 4}}
    c._linux(line.format(1), "", "192.168.0.5", ("tun0", 0, 0), view)
    now[0] = 2
    s = c._linux(line.format(5), "", "192.168.0.5", ("tun0", 0, 0), {**view, "syns": {"tun0 5.6.7.8 443": 6, "docker0 1.1.1.1 80": 0}}, closed)
    assert s.started == {("5.6.7.8", 443): 2}
    assert [(x.flow.app, x.waiting, x.down) for x in s.links] == [("vpn", False, 5), ("bot", True, 0)]
    assert [x[3] for x in s.closed] == ["lan", "bypass", "tunnel", ""]


def test_the_rules_count_new_connections(monkeypatch):
    elem = {"elem": {"val": {"concat": ["eth0", "1.2.3.4", 443]}, "counter": {"packets": 7, "bytes": 420}}}
    sets = [{"set": {"name": n, "elem": [elem]}} for n in ("syn4", "in4", "out4")]
    monkeypatch.setattr(block, "output", lambda *a: json.dumps({"nftables": sets}))
    assert block.wire_counts() == ({"eth0 1.2.3.4 443": [420, 420]}, {"eth0 1.2.3.4 443": 7})


@pytest.mark.skipif(not conns.LINUX, reason="Linux only")
def test_a_real_short_connection(tmp_path):
    """To the own address of this computer, closed at once"""
    import socket
    import time
    from sysnet import net
    ip = net.local_ip()
    if not ip:
        pytest.skip("offline")
    log, c = FlowLog(tmp_path), conns.Connections()
    with socket.create_server((ip, 0)) as door:
        port = door.getsockname()[1]
        threading.Thread(target=lambda: door.accept()[0].recv(1), daemon=True).start()
        for _ in range(2):
            log.add(c.sample())
            time.sleep(0.1)
        log.add(c.sample())
        socket.create_connection((ip, port)).close()
        time.sleep(0.3)
        log.add(c.sample())
        log.save()
    assert any(e.port == port and e.seconds < 2 for e in log.entries())


# -- devices

def test_what_kind_of_device():
    A = devices.Answers

    def judge(a, name="", vendor="", private=False, router=False):
        return devices.judge(a, name, vendor, private, router)[:2]
    assert judge(A(128, "DESKTOP-AB12CD3"), "DESKTOP-AB12CD3") == ("Windows", True)
    assert judge(A(128)) == ("Windows", False) and judge(A(64)) == ("os_unixlike", False) and judge(A()) == ("", False)
    assert judge(A(64), "Cans-iPhone", private=True) == ("iOS", False) and judge(A(64), private=True) == ("os_phone", False)
    assert judge(A(64, upnp="Linux/3.14 UPnP/1.0 FRITZ!Box 7590"), "fritz", "AVM GmbH", router=True) == ("FRITZ!OS", True)
    assert judge(A(64), "", "TP-Link", router=True) == ("os_network", False)
    assert judge(A(64, services={"_ipp._tcp"}), "", "Hewlett Packard") == ("os_printer", True)
    assert judge(A(64, services={"_apple-mobdev2._tcp", "_airplay._tcp"})) == ("iOS", True)
    assert judge(A(64), "", "Raspberry Pi Trading Ltd") == ("Raspberry Pi OS", False)
    assert judge(A(64, "NAS"), "NAS") == ("Linux", False)
    assert "TTL 64" in devices.judge(A(64), "", "", False, False)[2]


def test_answers_of_devices_are_read():
    head = (7).to_bytes(2, "big") + bytes(10) + bytes(34) + bytes(10)
    names = b"\x02" + b"WORKGROUP      \x00\x84\x00" + b"CANS-PC        \x00\x04\x00"
    assert devices.parse_netbios(head + names, 7) == "CANS-PC"
    assert devices.parse_netbios(head + names, 8) == "" and devices.parse_netbios(b"\0\x07", 7) == "" and devices.parse_netbios(head + b"\x09x", 7) == ""
    packet = bytes(12) + b"\x09_services\x07_dns-sd\x04_udp\x05local\0" + b"\x08_airplay\x04_tcp\xc0\x23" + b"\x04_ipp\x04_tcp\xc0\x23"
    assert devices.parse_bonjour(packet) == {"_airplay._tcp", "_ipp._tcp"}


@pytest.mark.skipif(sys.platform != "linux", reason="needs a second address")
def test_upnp_answer(monkeypatch):
    monkeypatch.setattr(devices, "_send", lambda *a: [b"HTTP/1.1 200 OK\r\nCACHE: 1\r\nServer: Linux/4.1 UPnP/1.0 webOS\x07TV/1\r\n\r\n"])
    assert devices.upnp("127.0.0.1") == "Linux/4.1 UPnP/1.0 webOSTV/1"
