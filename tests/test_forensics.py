import json
import os
import sys
from pathlib import Path

from sysnet import forensics
from sysnet.conns import Flow, Snapshot
from sysnet.geo import Countries


def test_countries():
    c = Countries()
    assert c.code("192.168.1.1") == c.code("198.18.2.14") == c.code("nonsense") == ""
    c.load()
    want = {"78.135.79.1": "TR", "2a01:4f8::1": "DE", "23.23.42.90": "US", "187.40.49.46": "DE", "2606:4700::1": "US"}
    assert {ip: c.code(ip) for ip in want} == want
    assert [c.name("DE", x) for x in ("en", "tr", "de", "ru")] == ["Germany", "Almanya", "Deutschland", "Германия"]
    assert c.name("??") == "??"
    broken = Countries(Path("/nowhere"))
    broken.load()
    assert broken.code("8.8.8.8") == ""


def test_journal_adds_up_and_forgets():
    now = [1000.0]
    j = forensics.Journal(lambda: now[0])

    def look(*flows):
        j.add(Snapshot(list(flows), "", True, 20))
    look(Flow("a", "TCP", "5.5.5.5", 443, 100.0, 10.0))
    now[0] += 20
    look(Flow("a", "TCP", "5.5.5.5", 443, 100.0, 10.0), Flow("b", "UDP", "6.6.6.6", 443, None, None))
    j.add(None)
    rows = {f.app: r for f, r in j.flows()}
    assert rows["a"]["seen"] == 2 and rows["a"]["down"] == 4000 and rows["a"]["first"] == 1000 and rows["a"]["last"] == 1020
    assert not rows["b"]["rated"]
    now[0] += 80_000
    look(Flow("b", "UDP", "6.6.6.6", 443, None, None))
    now[0] += 10_000
    look()
    assert list(j.rows) == [("b", "UDP", "6.6.6.6", 443)]
    j.LIMIT = 5
    look(*(Flow("c", "TCP", f"7.7.7.{i}", 443, 1, 1) for i in range(20)))
    assert len(j.rows) == 5


def test_no_user_name_or_secret_leaves(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home" / "anna"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home" / "anna"))
    home = Path.home()
    assert forensics.tidy(str(home / "x")) == "~" + os.sep + "x"
    assert forensics.tidy("/home/bob/.cache/y") == "/home/(other user)/.cache/y"
    auto = home / ".config/autostart"
    auto.mkdir(parents=True)
    (auto / "sync.desktop").write_text(f"[Desktop Entry]\nExec={home}/bin/sync --token=SECRET API=SECRET /srv/data %U\n")
    monkeypatch.setattr(forensics, "run", lambda *c: "PATH=/x\n# note\n*/5 * * * * /tmp/miner -p SECRET\n@reboot ~/a.sh\n"
                        if c[0] == "crontab" else "")
    found = forensics.autostarts()
    assert found == ["autostart: sync → ~/bin/sync /srv/data", "cron: /tmp/miner", "cron: ~/a.sh"] or \
        sys.platform == "win32"


def test_places_that_get_tampered_with(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "hosts").write_text("127.0.0.1 localhost localhost.localdomain\n1.2.3.4 bank.example  # hm\n"
                               "# SysNet blocks: begin\n0.0.0.0 blocked.example\n# SysNet blocks: end\n")
    (etc / "ld.so.preload").write_text("/tmp/evil.so\n")
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh/authorized_keys").write_text("ssh-ed25519 AAA a\n# x\n")
    t = forensics.tampering(tmp_path, tmp_path)
    assert t["extra_names_in_hosts_file"] == ["bank.example"] and t["ld_so_preload"] == ["/tmp/evil.so"]
    assert t["ssh_keys_that_may_log_in"] == 1


def test_live_programs():
    json.dumps(forensics.programs([Flow("x", "TCP", "1.1.1.1", 443)]))


def test_script_of_an_interpreter(tmp_path):
    class P:
        def __init__(self, *words):
            self.words = words

        def cmdline(self):
            return ["python3", *self.words]

        def cwd(self):
            return str(tmp_path)
    (tmp_path / "tool.py").write_text("")
    assert forensics._script(P("-u", "tool.py", "--password", "x")).endswith("tool.py")
    assert forensics._script(P("-c", "secret code")) == "(code given on the command line)"
    assert forensics._script(P("-m", "http.server")) == forensics._script(P()) == ""
