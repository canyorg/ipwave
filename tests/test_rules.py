import json
import os
import random
import subprocess
import sys
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt

from sysnet import block, eventlog, harden, ioc, respond, rules, scan, shield
from sysnet.i18n import LANGUAGES, T, TEXTS
from sysnet.probe import LINUX, WIN
from test_app import make


def test_words_and_stars():
    for pattern, text, fits in (("nmap *|hydra *", "nmap -sV x", True), ("* RU", "app 1.2.3.4:5 TCP RU", True), ("* RU", "app RUB", False), ("SSHD*accepted*", "sshd: Accepted password", True), ("", "x", True), ("a|", "x", False),
                                ("foo", "a FOO b", True), ("*a*a", "a", False), ("a*a", "a", False), ("a*a", "aa", True), ("*", "", True), ("||", "x", True), ("x*y*z", "xyyz", True), ("x*y*z", "xz", False), (".*", "abc", False)):
        assert rules.matches(pattern, text) == fits, (pattern, text)
    began = time.monotonic()
    for pattern in ("*a" * 150, "a*" * 150, "|".join("*a*b" for _ in range(70))):
        rules.matches(pattern, "a" * 2000)
    assert time.monotonic() - began < 0.5


def test_rules_count_wait_and_survive(tmp_path):
    now = [1e9]
    r = rules.Rules(tmp_path, clock=lambda: now[0])
    assert [x["source"] for x in r.listed()] == ["user", "admin"] and r.feed("user", "eve")[0].level == ioc.DANGER and not r.feed("log", "x")
    three = r.put({"source": "login", "name": "three", "count": 3, "minutes": 5})
    assert [len(r.feed("login", f"ssh root {i}")) for i in range(4)] == [0, 0, 1, 0]
    now[0] += 400
    assert not r.feed("login", "x") and not r.feed("login", "x")
    now[0] += 299
    assert r.feed("login", "x")[0].values["rule"] == three["id"]
    hot = r.put({"source": "cpu", "name": "hot", "limit": 90, "minutes": 2})
    found = []
    for percent, seconds in ((95, 60), (95, 59), (50, 10), (99, 60), (99, 60), (99, 10)):
        found.append(len(r.feed("cpu", "x", number=percent)))
        now[0] += seconds
    assert found == [0, 0, 0, 0, 0, 1]
    r.put({**hot, "on": False})
    assert not r.feed("cpu", "x", number=100) and not r.wants("cpu") and r.wants("login")
    r.put({"source": "log", "name": "a", "text": "error", "not": "harmless"})
    assert r.feed("log", "an ERROR") and not r.feed("log", "a harmless error")
    r.save_if()
    again = rules.Rules(tmp_path)
    assert len(again.listed()) == 5
    for x in again.listed():
        again.remove(x["id"])
    assert rules.Rules(tmp_path).listed() == []                                  # deleted ones stay deleted


def test_a_loud_rule_becomes_quiet(tmp_path):
    r = rules.Rules(tmp_path)
    r.put({"source": "log", "name": "all", "text": "a"})
    levels = [r.feed("log", f"a{i}")[0].level for i in range(40)]
    assert levels[:rules.LOUD] == [ioc.WARN] * rules.LOUD and set(levels[rules.LOUD:]) == {ioc.NOTE}


def test_broken_rules_are_left_out(tmp_path):
    rnd = random.Random(1)
    junk = [None, 5, -1, "x", [], {}, True, 1e400, "a" * 5000, "login", "stop", "\x00\u202e"]
    (tmp_path / "rules.json").write_text(json.dumps([{"source": "log", "act": "block", "id": "../x"}, 5, {"source": "nothing"}, *({k: rnd.choice(junk) for k in ("id", "source", "text", "not", "count", "minutes", "limit", "level", "act", "on", "name", "hits", "last")} for _ in range(300))]))
    r = rules.Rules(tmp_path)
    assert r.data and r.data[0]["id"] != "../x"
    for x in r.data:
        assert x["source"] in rules.SOURCES and x["act"] in rules.ACTIONS.get(x["source"], ("tell",)) and len(x["text"]) <= rules.LONG
    for source in rules.SOURCES:
        r.feed(source, "x" * 3000, number=5 if source in rules.NUMBERS else None)
    assert rules.tidy({"source": "user", "act": "lock"})["act"] == "tell"        # nothing to lock there


def test_new_users_and_administrators(tmp_path):
    passwd, group = tmp_path / "passwd", tmp_path / "group"
    passwd.write_text("root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\nbroken\n")
    group.write_text("wheel:x:10:anna\nusers:x:100:\n")
    a = rules.Accounts(tmp_path, lambda: rules.linux_accounts(passwd, group))
    assert a.look() == [] and a.look() == []
    passwd.write_text(passwd.read_text() + "svc:x:0:0::/x:/bin/bash\n")
    group.write_text("wheel:x:10:anna,bob\nusers:x:100:eve\n")
    again = rules.Accounts(tmp_path, lambda: rules.linux_accounts(passwd, group))       # also when the panel was closed
    assert again.look() == [("user", "svc (0)"), ("admin", "bob → wheel"), ("admin", "svc → root")] and again.look() == []


@pytest.mark.skipif(not WIN, reason="Windows only")
def test_windows_accounts_for_real():
    users, leaders = rules.windows_accounts()
    assert users and any("→" in x for x in leaders)


def test_follower(tmp_path, monkeypatch):
    place = tmp_path / "watched"
    place.mkdir()
    (place / "a").write_text("1")
    r = rules.Rules(tmp_path)
    r.data = []
    r.put({"source": "folder", "name": "f", "text": str(place), "not": "*.log"})
    r.put({"source": "log", "name": "l", "text": "sshd*Accepted*", "act": "block"})
    r.put({"source": "command", "name": "c", "text": "*sysnet-rule-test*", "act": "stop"})
    f = rules.Follower(tmp_path, r)
    f.accounts.read = lambda: ({}, set())
    entries = []
    monkeypatch.setattr(eventlog, "since", lambda t: entries)
    assert f.look() == []
    (place / "a").write_text("22")
    (place / "b").write_text("new")
    (place / "x.log").write_text("new")
    entries.append(eventlog.Event(time.time() + 1, 4, "sshd", "Accepted password for anna from 203.0.113.7 port 5"))
    f._due.clear()
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "sysnet-rule-test"])
    try:
        time.sleep(0.3)
        monkeypatch.setattr(os, "getpid", lambda: -1)                            # children of SysNet itself are left out
        found = f.look()
    finally:
        monkeypatch.undo()
        p.kill()
        p.wait()
    assert sorted(s.what.split(str(place))[0].strip() for s in found if s.who == "f") == ["+", "≠"]
    assert [s.ip for s in found if s.who == "l"] == ["203.0.113.7"] and [s.pid for s in found if s.who == "c"] == [p.pid]


def test_no_entry_of_the_log_is_missed_or_told_twice(tmp_path, monkeypatch):
    now, entries, asked = [1000.9], [], []
    r = rules.Rules(tmp_path)
    r.data = []
    r.put({"source": "log", "name": "l", "text": "proof"})
    f = rules.Follower(tmp_path, r, clock=lambda: now[0])
    monkeypatch.setattr(eventlog, "since", lambda t: [e for e in entries if e.time >= t])
    entries += [eventlog.Event(1000.5, 4, "a", "proof before the start"), eventlog.Event(1000.95, 4, "a", "proof 1")]
    now[0] = 1003.6
    assert [s.what for s in f.log()] == ["a: proof 1"]
    entries += [eventlog.Event(1003.5, 4, "a", "proof late"), eventlog.Event(1003.7, 4, "a", "proof 2")]
    now[0] = 1030
    assert [s.what for s in f.log()] == ["a: proof late", "a: proof 2"] and f.log() == []
    monkeypatch.undo()
    monkeypatch.setattr(eventlog, "run", lambda *a, **k: asked.append(a) or "")
    eventlog.journal(1003.7, 4, 10)
    assert "@1003" in asked[0]                                                    # never rounded up


def test_a_rule_from_a_line_of_the_log():
    r = rules.tidy(rules.from_entry("sshd", 0, "Failed password for root from 203.0.113.9 port 51122 ssh2", "x"))
    assert rules.matches(r["text"], "sshd: Failed password for root from 198.51.100.1 port 9 ssh2") and not rules.matches(r["text"], "sshd: Accepted password")
    assert rules.matches(rules.from_entry("Service Control Manager", 7045, "a|b", "x")["text"], "Service Control Manager 7045: A service was installed")


# ------------------------------------------------------------ intervention

def nap():
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


def test_programs_are_stopped_and_the_needed_ones_are_not(monkeypatch):
    p = nap()
    try:
        exe = respond.psutil.Process(p.pid).exe()
        assert respond.stop(p.pid, "/somewhere/else") == "gone" and p.poll() is None      # the number belongs to another one now
        monkeypatch.setattr(respond, "KEEP", {block.plain_name(os.path.basename(exe)).lower().removesuffix(".exe"), respond.psutil.Process(p.pid).name().lower().removesuffix(".exe"), block.plain_name(respond.psutil.Process(p.pid).name()).lower().removesuffix(".exe")})
        assert respond.stop(p.pid, exe) == "needed" and p.poll() is None
        monkeypatch.undo()
        assert respond.stop(p.pid, exe) == "" and p.wait(10) is not None and respond.stop(p.pid, exe) == "gone"
    finally:
        p.kill()
    assert respond.stop(os.getpid()) == "needed" and respond.stop(os.getppid()) == "needed" and respond.stop(-5) == "gone" and respond.stop(1) in ("needed", "denied", "gone")


def test_what_is_done_about_which_alarm():
    S = ioc.Sign
    assert respond.wanted(S("revshell", 3, "x")) == {"stop"} and respond.wanted(S("loose", 3, "x")) == {"stop", "lock"}
    for s in (S("revshell", 2, "x"), S("revshell", 3, "x", hand=True), S("usb", 3, "x"), S("rule", 3, "x", act="tell"), S("cpu", 3, "x")):
        assert respond.wanted(s) == set()
    assert respond.wanted(S("rule", 1, "x", act="lock")) == {"stop", "lock"} and respond.wanted(S("rule", 1, "x", act="block")) == {"block"}


def test_the_panel_intervenes_only_when_it_may(tmp_path, qt_wait):
    w = make(tmp_path)
    w.told = []
    w.alert = lambda *a, **k: w.told.append(a)
    for allowed in (False, True):
        w.shield.options["respond"] = allowed
        p = nap()
        try:
            w.note(ioc.Sign("revshell", 3, "python", f"x{allowed}", pid=p.pid, exe=respond.psutil.Process(p.pid).exe()))
            qt_wait(lambda: w.watchman.alarms.rows[-1].get("done") is not None, 5 if allowed else 1)
            assert (p.poll() is not None) == allowed and bool(w.watchman.alarms.rows[-1].get("done")) == allowed
        finally:
            p.kill()
            p.wait()
    from sysnet.alarmwindow import AlarmPage
    assert T["q_stop"] in AlarmPage.describe(w.watchman.alarms.rows[-1]) and any(T["q_stop"] in a[1] for a in w.told)
    s = ioc.Sign("revshell", 3, "python", "known one", pid=1)
    w.watchman.alarms.accept(s.key)
    w.carry_out = lambda s: pytest.fail("an accepted alarm")
    w.note(s)


@pytest.fixture
def qt_wait():
    from PySide6.QtWidgets import QApplication

    def wait(until, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end and not until():
            QApplication.processEvents()
            time.sleep(0.02)
    return wait


# ------------------------------------------------------------- the windows

def test_windows_in_every_language(tmp_path, monkeypatch, qt_wait):
    from PySide6.QtWidgets import QDialog

    from sysnet import protectwindow, rulepage
    w = make(tmp_path)
    for name in ("QMessageBox",):
        for module in (protectwindow, rulepage):
            monkeypatch.setattr(getattr(module, name), "question", staticmethod(lambda *a: protectwindow.QMessageBox.StandardButton.Yes))
            monkeypatch.setattr(getattr(module, name), "warning", staticmethod(lambda *a: None))
            monkeypatch.setattr(getattr(module, name), "information", staticmethod(lambda *a: None))
    for i, state in enumerate(shield.STATES):
        r = w.shield.cases.add(f"/x/<b>{i}</b>.exe", ("download", "new", "scan", "usb", "folder", "started")[i], "", 10 ** i)
        r.update(state=state, verdict=("bad", "odd", "fine", "", "bad", "odd")[i], vt=("3/70", "unknown", "limit", "", "0/5", "slow")[i], why=[["double", "<i>x"], ["nonsense", ""]], sha256="a" * 64, step="", error="rights")
    monkeypatch.setattr(harden, "look", lambda before: [harden.Item(k[2:], harden.OPEN, 3, "x=1", "cmd", "undo", "root" if k.startswith("d_k_") else "") for k in TEXTS if k.startswith("d_") and TEXTS[k][0].count("|") == 1 and len(TEXTS[k][0]) > 40])
    for code in LANGUAGES:
        w.set_language(code)
        for tab in range(4):
            w.show_protection(tab)
            w._protect_window.refresh(0)
            w._protect_window.grab()
        files = w._protect_window.files
        assert files.table.rowCount() == 6 and "<b>0" not in files.text.toHtml().replace("&lt;b&gt;", "")
        for y in range(6):
            files.table.selectRow(y)
            assert files.text.toPlainText()
        w.show_safety(4)
        page = w._safety_window.harden
        qt_wait(lambda: len(page.cards) > 20, 5)
        assert len(page.cards) > 20
        page.cards[0].tick.setChecked(True)
        w._safety_window.grab()
        for source in rules.SOURCES:
            d = rulepage.RuleDialog(w, {"source": source, "name": source, "text": "/x" if source == "folder" else "abc"})
            d.grab()
            d.finish()
            assert d.result() == QDialog.DialogCode.Accepted and d.rule["source"] == source
        d = rulepage.RuleDialog(w, {"source": "log", "name": "", "text": "*"})
        d.finish()
        assert d.result() != QDialog.DialogCode.Accepted
        w.show_alarms(3)
        for r in w.rules.listed():
            rulepage.condition(r)
        assert w._alarm_window.rules.build_templates().actions()
    for key in scan_keys():
        assert "s_" + key in TEXTS, key


def scan_keys():
    import re
    from pathlib import Path
    text = Path(scan.__file__).read_text(encoding="utf-8")
    return set(re.findall(r'r\.add\([^"\n]*"([a-z_0-9]+)"', text)) | set(scan.CALLS) | {w[0] for w in scan.WORDS} | {"endless", "allowed", "vt_clears", "engine", "unwanted", "listed", "vt", "sandbox"}


def test_rule_page_ticks_and_changes(tmp_path):
    w = make(tmp_path)
    w.show_alarms(3)
    page = w._alarm_window.rules
    assert page.table.rowCount() == 2
    page.table.item(0, 0).setCheckState(Qt.CheckState.Unchecked)
    assert not w.rules.listed()[0]["on"]
    w.tell_rules("admin", "eve → wheel")
    assert w.watchman.alarms.rows[-1]["kind"] == "rule"


def test_downloads_reach_the_alarms(tmp_path):
    w = make(tmp_path)
    w.told = []
    w.alert = lambda *a, **k: w.told.append((a, k))
    row = {"id": "a" * 16, "name": "x.exe", "home": "/x.exe", "source": "download", "sha256": "b" * 64, "state": "locked", "verdict": "bad", "why": [["engine", "ClamAV: Evil"]]}
    w.protect("bad", row)
    w.protect("odd", {**row, "sha256": "c" * 64, "name": "y"})
    w.protect("fine", {**row, "state": "released"})
    w.protect("ransom", {"name": "x", "home": "/d/x", "who": "cat", "pid": 0, "mb": 9.0})
    w.protect("scanned", {"n": 0, "worked": True, "stopped": False, "mode": "quick", "looked": 5})
    assert [e["kind"] for e in w.watchman.alarms.rows] == ["malware", "suspect", "trap"] and len(w.told) == 5 and "ClamAV: Evil" in w.told[0][0][1]
    w.show_protection()
    w._protect_window.close()


# ------------------------------------------------------------- hardening

@pytest.mark.skipif(not LINUX, reason="the root part only exists on Linux")
def test_kernel_settings_come_and_go(tmp_path, monkeypatch):
    first = {"kernel/kptr_restrict": "0", "kernel/dmesg_restrict": "0", "kernel/perf_event_paranoid": "4", "kernel/yama/ptrace_scope": "0", "net/ipv4/conf/all/rp_filter": "0", "net/ipv4/conf/default/rp_filter": "1"}
    for name, value in first.items():
        (tmp_path / "proc/sys" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "proc/sys" / name).write_text(value + "\n")
    monkeypatch.setattr(block, "ROOT", tmp_path)
    monkeypatch.setattr(block, "tool", lambda *a, **k: True)
    monkeypatch.setattr(block, "output", lambda *a: "")
    monkeypatch.setattr(block.shutil, "which", lambda *a, **k: None)

    def now():
        return {n: (tmp_path / "proc/sys" / n).read_text().strip() for n in first}
    block.command(["harden", "secrets", "trace", "spoof", "bpf"])
    assert now() == {**first, "kernel/kptr_restrict": "1", "kernel/dmesg_restrict": "1", "kernel/yama/ptrace_scope": "1", "net/ipv4/conf/all/rp_filter": "2"}        # the stricter 4 stays
    assert set(block.read_options()["hard"]) == {"secrets", "trace", "spoof", "bpf"}
    (tmp_path / "proc/sys/kernel/kptr_restrict").write_text("0")                  # a restart
    block.command(["apply"])
    assert now()["kernel/kptr_restrict"] == "1"
    (tmp_path / "proc/sys/kernel/yama/ptrace_scope").write_text("2")              # somebody made it stricter meanwhile
    block.command(["harden", "off"])
    assert now() == {**first, "kernel/yama/ptrace_scope": "2"} and block.read_options()["hard"] == {} and not block.helper_file().exists()
    for bad in (["harden", "kernel/x"], ["harden", "secrets", "secrets"], ["harden", "../../etc"]):
        with pytest.raises(block.Failed):
            block.command(bad)
    (tmp_path / "x.json").write_text(json.dumps({"hard": {"secrets": {"../../etc/passwd": "1"}, "trace": {"kernel/yama/ptrace_scope": "0\n1"}, "files": {"fs/suid_dumpable": "1"}, "x": {}}}))
    assert block.read_options(tmp_path / "x.json")["hard"] == {"files": {"fs/suid_dumpable": "1"}}


def test_windows_settings_come_and_go(tmp_path):
    store = {"llmnr": None, "uac": 0, "endings": 1, "rdp": 0, "nla": 0}
    ran = []

    def admin(commands):
        ran.extend(commands)
        for c in commands:
            k = next(k for k in harden.KEYS if f"\\{k.path}\" /v {k.name} " in c)
            store[k.key] = None if c.startswith("reg delete") else int(c.split("/d ")[1].split()[0])

    def read(k):
        return store.get(k.key)
    before = harden.Before(tmp_path)
    items = {i.key: i for i in harden.windows_items({}, read)}
    assert items["w_uac"].state == harden.OPEN and items["w_smb1"].state == harden.GOOD and "/d 1 /f" in items["w_uac"].command
    assert harden.windows_change(["uac", "llmnr", "nonsense"], True, before, read, admin) == [] and store["uac"] == 1 and store["llmnr"] == 0
    assert {i.key: i for i in harden.windows_items(harden.Before(tmp_path).data, read)}["w_llmnr"].state == harden.OURS
    assert harden.windows_change(["llmnr"], False, before, read, admin) == [] and store["llmnr"] is None and "llmnr" not in before.data
    assert harden.windows_change(["rdp"], True, before, read, lambda c: None) == ["w_rdp"] and "rdp" not in before.data         # the user said no to Windows
    before.data["uac"] = "1; calc.exe"                                            # somebody changed the file
    harden.windows_change(["uac"], False, before, read, admin)
    assert all("calc" not in c for c in ran)


def test_hardening_of_this_computer():
    items = harden.look({})
    assert items and (harden.score(items) or 0) <= 100
    for i in items:
        assert f"d_{i.key}" in TEXTS and TEXTS[f"d_{i.key}"][0].count("|") == 1, i


@pytest.mark.skipif(WIN, reason="rights work differently there")
def test_loose_keys(tmp_path, monkeypatch):
    (tmp_path / ".ssh").mkdir(mode=0o755)
    for name, mode in (("id_ed25519", 0o644), ("id_ed25519.pub", 0o644), ("config", 0o644), ("old", 0o600)):
        (tmp_path / ".ssh" / name).write_text("x")
        (tmp_path / ".ssh" / name).chmod(mode)
    (tmp_path / ".ssh" / "link").symlink_to("/etc/passwd")
    assert sorted(p.name for p in harden.loose_keys(tmp_path)) == [".ssh", "id_ed25519"]
    monkeypatch.setattr(harden.Path, "home", classmethod(lambda c: tmp_path))
    assert harden.own(["keys", "home"]) == [] and not harden.loose_keys(tmp_path) and not tmp_path.stat().st_mode & 0o007


# ------------------------------------------------------------- the log

def test_parts_of_the_log(monkeypatch):
    asked = []
    monkeypatch.setattr(eventlog, "run", lambda *a, **k: asked.append(a) or "")
    monkeypatch.setattr(eventlog.shutil, "which", lambda n: n)
    for name in eventlog.PARTS:
        assert f"l_{name}" in TEXTS
        eventlog.part(name, 3600)
    assert len(asked) == len(eventlog.PARTS) and (WIN or any("_TRANSPORT=kernel" in a for a in asked))


def test_windows_entries_as_xml():
    one = ("<Event xmlns='x'><System><Provider Name='Service Control Manager' Guid='{1}'/><EventID Qualifiers='16384'>7045</EventID><Level>4</Level><TimeCreated SystemTime='2027-01-02T08:00:01.1234567Z'/></System>"
           "<RenderingInfo><Message>A service was\r\n installed &amp; started\u202e</Message></RenderingInfo></Event>")
    e, = eventlog.parse_wevtutil(one, "System")
    assert (e.id, e.source, e.level, e.text.replace("\u202e", "")) == (7045, "Service Control Manager", 4, "A service was installed & started") and abs(e.time - 1798876801.12) < 0.1
    for text in ("", "<Event ", "<Event x" * 1000, one.replace("7045", "x"), one.replace("2027", "99999"), one[:200]):
        eventlog.parse_wevtutil(text)
    began = time.monotonic()
    eventlog.parse_wevtutil("<Event <Message>" * 20_000)
    assert time.monotonic() - began < 5
