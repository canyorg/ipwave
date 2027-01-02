"""The last minute, open ports, latency and loss, and who uses a file"""
import json
import os
import socket
import subprocess
import sys
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from sysnet import block, conns, doors, holders, live, sysinfo
from sysnet.i18n import LANGUAGES, TEXTS, T
from sysnet.sysinfo import Look, Process
from test_app import A, make

LINUX = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
EVIL = '<img src=x>\u202egnp\n"'


def stats(read, write, ms, name="sda"):
    return f"   8       0 {name} 10 0 {read} 5 7 0 {write} 9 0 {ms} 14 0 0 0\n"


# -- disks, hard faults, speed of the processor

@LINUX
def test_disk_rates_and_busy_time(tmp_path):
    now = [0.0]

    def put(text, faults):
        (tmp_path / "diskstats").write_text(text)
        (tmp_path / "vmstat").write_text(f"pgfault 9\npgmajfault {faults}\n")
    put(stats(0, 0, 0) + stats(0, 0, 0, "sda1") + stats(50, 50, 50, "loop0"), 100)
    m = live.Meter(lambda: now[0], tmp_path, real=lambda n: n in ("sda", "sdb"))
    now[0] = 2.0
    put(stats(4000, 2000, 500) + stats(9999, 9999, 999, "sda1") + stats(7, 7, 7, "sdb"), 150)
    look = m.look(2.0, 4.0)
    assert [(d.name, d.read, d.write, d.busy) for d in look.disks] == [("sda", 1_024_000, 512_000, 25), ("sdb", 0, 0, 0)]
    assert (look.read, look.write, look.busy, look.faults, look.clock) == (1_024_000, 512_000, 25, 25, 50)
    assert m.look().disks == []                                        # no time has passed
    now[0] = 3.0
    put(stats(0, 0, 0), 0)                                             # counters start again, for example after sleeping
    look = m.look()
    assert (look.read, look.write, look.busy, look.faults, look.clock) == (0, 0, 0, 0, None)
    now[0] = 4.0
    for odd in ("", "x y z\n", stats("9" * 30, "-1", "٣"), "\0" * 50, "8 0 ../../x" + " 1" * 12):
        put(odd, "x")
        now[0] += 1
        assert m.look().disks == [] and m.look().busy is None


def test_what_is_tight():
    t = live.tight
    assert t(20, 10, 5, 50, 0) == "" and t(95, 10, 5, 50, 0) == "cpu" and t(20, 97, 5, 50, 0) == "disk" and t(20, 10, 99, 50, 0) == "net"
    assert t(95, 97, 99, 95, 0) == "memory" and t(20, 99, 5, 85, 900) == "memory" and t(20, None, None, 85, None) == ""


@LINUX
def test_what_a_program_writes(tmp_path):
    w = sysinfo.ProcessWatch(disk=True)
    w.look()
    with open(tmp_path / "x", "wb") as f:
        f.write(os.urandom(3_000_000))
        f.flush()
        os.fsync(f.fileno())
    found = {p.pid: p for p in w.look()}
    assert found[os.getpid()].write is not None and found[os.getpid()].read is not None
    assert sysinfo.ProcessWatch().look()[0].read is None               # only asked for while somebody looks
    g = sysinfo.Group("a", [Process(1, "a", read=5.0), Process(2, "a")])
    assert g.read == 5 and g.write is None


def test_look_has_everything():
    r = sysinfo.Reader(4.0)
    time.sleep(0.05)
    look = r.look(processes=True)
    assert look.live is not None and look.processes


# -- open ports

SS = ('tcp   LISTEN 0      128    0.0.0.0:22     0.0.0.0:*    users:(("sshd",pid=7,fd=3)) ino:5 sk:1 cgroup:/system.slice/sshd.service <->\n'
      'tcp   LISTEN 0      128    [::]:22     [::]:*    users:(("sshd",pid=7,fd=4)) ino:6 sk:2 cgroup:/system.slice/sshd.service v6only:1 <->\n'
      'tcp   LISTEN 0      511    127.0.0.1:6379     0.0.0.0:*    uid:990 ino:7 sk:3 cgroup:/system.slice/redis.service <->\n'
      'udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:*    uid:193 ino:8 sk:4 cgroup:/system.slice/systemd-resolved.service <->\n'
      'udp   UNCONN 0      0      *:1716    *:*    users:(("kdeconnectd",pid=9,fd=3)) uid:1000 ino:9 sk:5 cgroup:/user.slice/x.scope <->\n'
      'tcp   LISTEN 0      5      [::ffff:127.0.0.1]:8005   *:*   users:(("java",pid=10,fd=3)) uid:1000 ino:9 sk:5 cgroup:/user.slice/x.scope <->\n')


def test_open_ports():
    found = {(d.proto, d.port): d for d in doors.parse(SS, {"7": {"exe": "/usr/sbin/sshd", "user": "root"}})}
    ssh = found["TCP", 22]
    assert (ssh.app, ssh.reach, ssh.addresses, ssh.user, ssh.exe, ssh.service, ssh.flow.system) == ("sshd", "network", ["0.0.0.0", "::"], "root", "/usr/sbin/sshd", "SSH", True)
    assert found["TCP", 6379].reach == "self" and not found["TCP", 6379].naked and found["TCP", 6379].app == "redis" and found["TCP", 6379].user == "990"
    assert found["UDP", 53].reach == "self" and found["UDP", 1716].reach == "network" and found["TCP", 8005].reach == "self" and len(found) == 5
    bare = doors.parse(SS.replace("127.0.0.1:6379", "192.168.0.5:6379"))
    assert [d.port for d in bare if d.naked] == [6379]


def test_a_program_cannot_forge_its_port():
    evil = 'tcp   LISTEN 0 5 0.0.0.0:4444 0.0.0.0:* users:(("x",pid=1,fd=1",pid=66,fd=3)) uid:1000 ino:9 sk:5 cgroup:/a <->\n'
    d = doors.parse(evil)[0]
    assert d.port == 4444 and d.reach == "network" and d.pid == 66 and d.app != "x"
    for odd in ("", "tcp\n", "tcp LISTEN\n", "tcp LISTEN 0 5 :99999999 x\n", "icmp UNCONN 0 0 *:5 *:*\n", "tcp LISTEN 0 5 1.2.3.4:٣ *:*\n", ":" * 50_000, "tcp " + " " * 50_000):
        begin = time.monotonic()
        assert doors.parse(odd) == [] and time.monotonic() - begin < 1


def test_the_look_finds_our_own_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
        found, left_out = doors.look()
        mine = [d for d in found if d.proto == "TCP" and d.port == port]
        if sys.platform != "linux" or conns.run("ss", "-V"):
            assert len(mine) == 1 and mine[0].reach == "self" and mine[0].pid == os.getpid() and left_out >= 0


# -- latency and loss

def test_latency_and_loss():
    line = ('ESTAB 0 0 10.0.0.2:5000 9.9.9.9:443 users:(("x",pid=5,fd=5)) uid:1000 ino:1 sk:1 cgroup:/rtt:1/1 retrans:0/900 <-> cubic rto:204 rtt:{}/3.1 '
            'bytes_sent:9 bytes_acked:9 bytes_received:9 data_segs_out:{} retrans:0/{} minrtt:2.5\n')
    s = next(iter(conns.parse_ss(line.format("48.25", 200, 6)).values()))
    assert (s.rtt, s.parts, s.again) == (48.25, 200, 6)
    c, t = conns.Connections(lambda: clock[0]), line.format(40, 100, 1) + line.format(310, 100, 9).replace(":5000", ":5001")
    clock = [0.0]
    c._linux(t, "", None)
    clock[0] = 1.0
    f = c._linux(t, "", None).flows[0]
    assert (f.rtt, f.parts, f.again, f.lost) == (310, 200, 10, 5)
    assert conns.Flow("a", "TCP", "9.9.9.9", 443, parts=5, again=5).lost is None and conns.Flow("a", "UDP", "9.9.9.9", 443).rtt is None
    assert next(iter(conns.parse_ss(line.format("9" * 40, 1, 1)).values())).rtt is None


# -- who uses this file?

@LINUX
def test_who_uses_a_file(tmp_path):
    (tmp_path / "in").mkdir()
    f = tmp_path / "in" / "data.txt"
    f.write_text("x")
    p = subprocess.Popen([sys.executable, "-c", f"import sys; f = open({str(f)!r}, 'a'); print('ready', flush=True); sys.stdin.read()"], cwd=tmp_path / "in",
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        p.stdout.readline()
        assert [(h.process.pid, h.path, h.how) for h in holders.find(str(f)).found] == [(p.pid, str(f), {"writes"})]
        assert {(h.path, *h.how) for h in holders.find(f'"{tmp_path}" ').found if h.process.pid == p.pid} == {(str(f), "writes"), (str(tmp_path / "in"), "inside")}
        link = tmp_path / "link"
        link.symlink_to(f)
        assert [h.process.pid for h in holders.find(str(link)).found] == [p.pid]
        f.unlink()
        assert [h.path for h in holders.find("DATA.TXT").found if h.process.pid == p.pid] == [f"{f} (deleted)"]
    finally:
        p.stdin.close()
        p.wait(10)
        p.stdout.close()
    assert holders.find("data.txt").found == []
    for text, problem in (("ab", "short"), ("", "short"), ("\0/etc", "short"), ("/no/such/file", "missing"), (str(f), "missing")):
        assert holders.find(text).problem == problem
    assert holders.find(str(tmp_path)).found == []


@LINUX
def test_file_search_has_an_end(tmp_path, monkeypatch):
    for pid in range(1, 40):
        (tmp_path / str(pid) / "fd").mkdir(parents=True)
        for n in range(40):
            (tmp_path / str(pid) / "fd" / str(n)).symlink_to(f"/evil/{n}")
    monkeypatch.setattr(holders, "process", lambda pid, me: Process(pid, "x"))
    found = holders.find_linux("evil", "", tmp_path)
    assert found.cut and holders.MOST <= len(found.found) <= holders.MOST + 40
    ticks = iter(range(0, 10_000, 5))
    assert holders.find_linux("nothing", "", tmp_path, lambda: float(next(ticks))).cut


def test_one_odd_file_does_not_hide_the_others(tmp_path, monkeypatch):
    for n in range(60):
        (tmp_path / f"{n:02}").write_text("")
    used, asked = str(tmp_path / "30"), []

    def holders_of(files):
        asked.append(len(files))
        return [7] if files == [used] else None if str(tmp_path / "31") in files else [7] if used in files else []
    monkeypatch.setattr(holders, "holders_of", holders_of)
    monkeypatch.setattr(holders, "process", lambda pid, me: Process(pid, "x"))
    monkeypatch.setattr(holders.re, "match", lambda *a: True)
    found = holders.find_windows(str(tmp_path), "")
    assert [(h.process.pid, h.path) for h in found.found] == [(7, used)] and not found.cut and 3 <= len(asked) < 60
    ticks = iter(range(0, 1000, 10))
    assert holders.find_windows(str(tmp_path), "", lambda: float(next(ticks))).cut


# -- the pages

def test_the_live_page(tmp_path):
    w = make(tmp_path)
    w.show_system(page=1)
    p = w._system_window.live_page
    assert w._system_window.tabs.currentWidget() is p
    Mem = type("M", (), {"percent": 95.0, "total": 16e9, "available": 1e9, "free": 1e9})
    procs = [Process(1, EVIL, "cy", 70, int(9e9), read=5e6, write=1e6), Process(2, "code", "cy", 5, int(1e9))]
    busy = live.Live([live.DiskNow("sda", 9e6, 2e6, 99.0)], 1200.0, 80.0)
    w.flows = conns.Snapshot([conns.Flow("code", "TCP", "9.9.9.9", 443, 9e5, 1e4)])
    w.speeds.data = [{"down": 8.0, "up": 2.0}]
    for n, lang in enumerate(LANGUAGES):
        T.set(lang)
        for i in range(70):
            p.show_look(Look(97, [97.0], 90.0, [90.0], 3.0, memory=Mem, processes=procs, fan=0.0, live=busy), 1000.0 * (n + 1) + i)
        assert p.head.text().startswith(T["v_memory"].split("{")[0][:20]) and "\n" not in p.head.text() and "\u202e" not in p.head.text() + p.cpu.best
        assert len(p.cpu.values) <= 67 and (T["v_rest"] in p.disk.best) == (sys.platform != "win32")
        w._system_window.grab()
    T.set("en")
    for i in range(10):
        p.show_look(Look(3, [3.0], memory=None), 9000.0 + i)           # nothing known, nobody busy
    assert p.head.text() == T["v_calm"] and len(p.cpu.values) == 10
    w._system_window.grab()
    w._system_window.close()
    for key in ("sys_tabs", "flow_tabs", "proc_cols", "f_cols", "d_cols"):
        assert len({v.count("|") for v in TEXTS[key]}) == 1, key


def test_the_scale_of_a_chart():
    from sysnet.livepage import nice
    assert [nice(v) for v in (100_000, 100_001, 210_000, 5e6, 5.1e6, 9.9e8)] == [100_000, 200_000, 500_000, 5_000_000, 10_000_000, 1_000_000_000]


def test_the_ports_page(tmp_path, monkeypatch):
    w = make(tmp_path)
    found = [*doors.parse(SS.replace("127.0.0.1:6379", "0.0.0.0:6379")), doors.Door("TCP", 9, EVIL, 5, EVIL, EVIL, addresses=["0.0.0.0"], reach="network")]
    monkeypatch.setattr(doors, "look", lambda: (found, 3))
    f = A.FlowsWindow(w)
    f.tabs.setCurrentWidget(f.doors)
    for _ in range(300):
        A.QApplication.processEvents()
        if f.doors.found:
            break
        time.sleep(0.01)
    assert f.past.bar.isHidden() and f.doors._tick.isActive() and f.doors.table.rowCount() == len(found)
    assert "Redis" in f.doors.head.text() and "\u202e" not in f.doors.table.item(len(found) - 1, 1).text()
    told = []
    monkeypatch.setattr(w, "show_details", told.append)
    f.doors.table.cellDoubleClicked.emit(0, 0)
    assert told[0].app == "sshd" and f.doors.build_menu(found[0]).actions()
    f.tabs.setCurrentIndex(1)
    assert not f.doors._tick.isActive() and not f.past.bar.isHidden()
    f.close()


def test_the_file_page(tmp_path, monkeypatch):
    w = make(tmp_path)
    w.show_system(page=9)
    p, ended = w._system_window.file_page, []
    assert w._system_window.tabs.currentWidget() is p
    answer = holders.Answer([holders.Holder(Process(5, EVIL, "cy", mine=True), "/x/" + EVIL, {"open", "writes"}), holders.Holder(Process(5, EVIL, "cy", mine=True), "/y", {"loaded"})], 3, True)
    p.show_result(answer)
    assert p.table.rowCount() == 2 and "\u202e" not in p.table.item(0, 4).text() and T["f_hidden"].format(n=3) in p.head.text() and not p.stop.isEnabled()
    p.table.selectAll()
    assert p.stop.isEnabled() and [q.pid for q in p.chosen()] == [5]
    monkeypatch.setattr(A.QMessageBox, "question", lambda *a, **k: A.QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(w, "end_processes", lambda found, force, parent=None: ended.append((found, force)))
    p.end(True)
    assert ended[0][0][0].pid == 5 and ended[0][1]
    for problem in ("short", "missing", "path"):
        p.show_result(holders.Answer(problem=problem))
        assert p.head.text() == T["f_" + problem] and p.table.rowCount() == 0
    p.show_result(None)
    w._system_window.close()


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows has these")
def test_windows_counters_and_restart_manager(tmp_path):
    m = live.Meter()
    time.sleep(1.1)
    look = m.look()
    assert look.disks and look.faults is not None and all(0 <= (d.busy or 0) <= 100 for d in look.disks)
    f = tmp_path / "ä b.txt"
    with open(f, "w"):
        assert [h.process.pid for h in holders.find(str(f)).found] == [os.getpid()] and os.getpid() in {h.process.pid for h in holders.find(str(tmp_path)).found}
    assert holders.find(str(f)).found == [] and holders.find("word").problem == "path" and holders.find("C:\\nix\\x").problem == "missing"


@LINUX
def test_the_full_view_tells_about_ports(monkeypatch):
    monkeypatch.setattr(conns, "ask_full_view", lambda: json.loads(json.dumps({"listening": SS, "processes": {"9": {"exe": "/usr/bin/kdeconnectd", "user": "cy"}}})))
    found, left_out = doors.look()
    assert next(d for d in found if d.pid == 9).user == "cy" and [d.reach for d in found] == sorted((d.reach for d in found), key=lambda r: r != "network") and left_out == 0
    monkeypatch.setattr(conns, "ask_full_view", lambda: {"listening": 5})
    doors.look()
    assert block.tidy_ss("") == ""
