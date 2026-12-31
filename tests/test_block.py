import json
import os
import shutil
import subprocess
import sys
import time

import pytest

from sysnet import block

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")


@pytest.mark.parametrize("text, want", [
    ("93.184.216.34", ("ip", "93.184.216.34")), (" 93.184.216.34:443 ", ("ip", "93.184.216.34")),
    ("http://93.184.216.34/x/1", ("ip", "93.184.216.34")), ("198.51.100.9/24", ("ip", "198.51.100.0/24")),
    ("[2001:DB8::1]:443", ("ip", "2001:db8::1")), ("::ffff:1.2.3.4", ("ip", "1.2.3.4")),
    ("https://www.YouTube.com/watch?v=1", ("site", "youtube.com")), ("example.com:8080", ("site", "example.com")),
    ("müller.de", ("site", "xn--mller-kva.de")), ("a.b.co.uk.", ("site", "a.b.co.uk")),
])
def test_targets(text, want):
    assert block.parse_target(text) == want
    assert block.parse_target(want[1]) == want       # the root side reads the same


@pytest.mark.parametrize("text", [
    "", "localhost", "x.localhost", "com", "127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "0.0.0.0/0", "::/0",
    "10.0.0.0/7", "224.0.0.1", "255.255.255.255", "1.2.3", "1.2.3.4/99", "a b.com", "a.com\n1.1.1.1 b.com",
    "-x.com", "x..com", "a.com;reboot", "a.com#", "$(id).com", "1.2.3.4 accept", "x" * 70 + ".com"])
def test_refused(text):
    if text == "a.com#":                             # the rest of a pasted link is dropped
        assert block.parse_target(text) == ("site", "a.com")
        return
    with pytest.raises(ValueError):
        block.parse_target(text)


def test_hosts_section_leaves_the_rest_alone():
    for old in ("127.0.0.1 localhost\n10.0.0.5 nas\n", "127.0.0.1 localhost\r\n", ""):
        one = block.hosts_text(old, ["a.com"])
        assert one.startswith(old) and "0.0.0.0 a.com www.a.com m.a.com\n:: a.com" in one
        two = block.hosts_text(one + "10.0.0.6 added-later\n", ["b.com"])
        assert "a.com" not in two and two.count(block.BEGIN) == 1 and "added-later" in two
        assert block.hosts_text(one, []) == old


@pytest.fixture
def system(tmp_path, monkeypatch):
    """A pretend computer: files in a folder, commands only noted."""
    calls = []
    monkeypatch.setattr(block, "ROOT", tmp_path)
    monkeypatch.setattr(block, "tool", lambda *c, text=None, check=True: calls.append((c, text)) or True)
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/hosts").write_text("127.0.0.1 localhost\n")
    return tmp_path, calls


def test_block_expire_and_leave_nothing_behind(system, monkeypatch):
    root, calls = system
    block.command(["add", "https://example.com/x", "900"])
    block.command(["add", "198.51.100.7", "0"])
    assert [(b["target"], b["until"] is None) for b in block.read_blocks()] == [
        ("example.com", False), ("198.51.100.7", True)]
    assert "example.com" in (root / "etc/hosts").read_text()
    assert (root / "etc/systemd/system/sysnet-block.timer").exists()
    assert block.helper_file().read_bytes() == open(block.__file__, "rb").read()
    assert block.state_file().stat().st_mode & 0o777 == 0o644 and block.helper_file().stat().st_mode & 0o022 == 0
    block.command(["add", "198.51.100.7", "60"])         # again: only the time changes
    assert len(block.read_blocks()) == 2
    later = time.time() + 100
    monkeypatch.setattr(block.time, "time", lambda: later)
    block.command(["apply"])
    assert [b["target"] for b in block.read_blocks()] == ["example.com"]
    assert calls[-1][0][0] != "nft" and "delete table" in [t for c, t in calls if c[0] == "nft"][-1]
    monkeypatch.setattr(block.time, "time", lambda: later + 900)
    block.command(["apply"])
    left = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
    assert left == ["etc/hosts"] and (root / "etc/hosts").read_text() == "127.0.0.1 localhost\n"


def test_failure_changes_nothing(system, monkeypatch):
    root, _ = system
    block.command(["add", "example.com", "0"])
    before = (root / "etc/hosts").read_text()

    def broken(*c, text=None, check=True):
        if c[:2] == ("systemctl", "enable") and len(block.read_blocks()) == 1 and "b.com" in \
                (root / "etc/hosts").read_text():
            raise block.Failed("no systemd")
        return True
    monkeypatch.setattr(block, "tool", broken)
    with pytest.raises(block.Failed):
        block.command(["add", "b.com", "0"])
    assert (root / "etc/hosts").read_text() == before and len(block.read_blocks()) == 1


def test_bad_state_or_arguments(system):
    block.state_file().parent.mkdir(parents=True)
    block.state_file().write_text(json.dumps([{"target": "1.1.1.1 accept", "until": None}]))
    assert block.read_blocks() == []
    for args in ([], ["add", "a.com"], ["add", "a.com", "-1"], ["add", "a.com", "99999999999"], ["x"]):
        with pytest.raises(block.Failed):
            block.command(args)


@pytest.mark.skipif(not shutil.which("nft") or os.geteuid() != 0, reason="needs root and nft")
def test_real_firewall_accepts_the_rules():
    ips = ["198.51.100.7", "203.0.113.0/24", "2001:db8::1", "2001:db8:1::/48"]
    for n in (ips, []):
        p = subprocess.run(["unshare", "-n", "nft", "-f", "-"], input=block.rules(n), text=True, capture_output=True)
        assert p.returncode == 0, p.stderr


def test_time_of_a_block_can_be_changed(system):
    block.command(["add", "example.com", "900"])
    block.command(["add", "198.51.100.7", "900"])
    block.command(["add", "198.51.100.7", "example.com", "0"])        # both, without end
    assert [(b["target"], b["until"]) for b in block.read_blocks()] == [("example.com", None), ("198.51.100.7", None)]
    block.command(["add", "example.com", "60"])
    assert 0 < block.read_blocks()[0]["until"] - time.time() <= 60 and block.read_blocks()[1]["until"] is None


def test_failed_change_keeps_the_old_time(system, monkeypatch):
    block.command(["add", "example.com", "900"])
    before = block.read_blocks()
    real, calls = block.set_timer, []

    def once_broken(on):
        calls.append(on)
        if len(calls) == 1:
            raise block.Failed("x")
        real(on)
    monkeypatch.setattr(block, "set_timer", once_broken)
    with pytest.raises(block.Failed):
        block.command(["add", "example.com", "0"])
    assert block.read_blocks() == before


def test_batch_with_one_password(system, monkeypatch):
    root, calls = system
    block.command(["add", "old.example", "0"])
    monkeypatch.setattr(block.shutil, "which", lambda name: f"/usr/bin/{name}")
    (root / "sys/class/net/wlan0/wireless").mkdir(parents=True)
    block.command(["batch", json.dumps([
        {"do": "add", "target": "198.51.100.7", "seconds": 3600}, {"do": "add", "target": "bad.example", "seconds": 0},
        {"do": "remove", "target": "old.example"}, {"do": "firewall_on"}, {"do": "wifi_powersave_off"}])])
    assert [b["target"] for b in block.read_blocks()] == ["198.51.100.7", "bad.example"]
    ran = [c for c, _ in calls]
    assert ("systemctl", "enable", "--now", "firewalld") in ran and ("iw", "dev", "wlan0", "set", "power_save", "off") in ran
    assert "wifi.powersave = 2" in (root / "etc/NetworkManager/conf.d/wifi-powersave-off.conf").read_text()


@pytest.mark.parametrize("steps", [
    [{"do": "add", "target": "127.0.0.1", "seconds": 0}], [{"do": "add", "target": "a.com", "seconds": -5}],
    [{"do": "add", "target": "a.com"}], [{"do": "rm -rf", "target": "a.com"}], {"do": "add"}, ["x"], [{}],
    [{"do": "add", "target": "ok.example", "seconds": 0}, {"do": "add", "target": "a b", "seconds": 0}]])
def test_bad_batch_changes_nothing(system, steps):
    with pytest.raises((block.Failed, ValueError, KeyError, TypeError)):
        block.command(["batch", json.dumps(steps)])
    assert block.read_blocks() == []
