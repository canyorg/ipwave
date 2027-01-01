"""Settings for a faster internet: root part, the look at the computer, the window, and did it help?"""
import json
import os
import sys
import threading
from datetime import datetime, timedelta

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from sysnet import block, boost, store
from sysnet.i18n import LANGUAGES, T
from test_app import A, make

LINUX = pytest.mark.skipif(sys.platform != "linux", reason="the root part only exists on Linux")
ID = "0f0f0f0f-1111-2222-3333-444444444444"
SMALL = {"core/rmem_max": "212992", "core/wmem_max": "212992", "ipv4/tcp_rmem": "4096\t131072\t6291456", "ipv4/tcp_wmem": "4096\t16384\t4194304",
         "ipv4/tcp_congestion_control": "cubic", "ipv4/tcp_available_congestion_control": "reno cubic bbr", "ipv4/tcp_mtu_probing": "0"}


def machine(tmp_path, monkeypatch, saving=True, **values):
    """A computer in a folder with one Wi-Fi adapter; returns (its settings, commands that were started)"""
    for name, text in {**SMALL, **values}.items():
        p = tmp_path / "proc/sys/net" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text + "\n")
    (tmp_path / "sys/class/net/wlan0/wireless").mkdir(parents=True)
    wifi, ran = {"saves": saving}, []

    def tool(*cmd, text=None, check=True):
        ran.append(cmd)
        if cmd[:3] == ("iw", "dev", "wlan0"):
            wifi["saves"] = cmd[-1] == "on"
        return True
    monkeypatch.setattr(block, "ROOT", tmp_path)
    monkeypatch.setattr(block, "tool", tool)
    monkeypatch.setattr(block, "output", lambda *cmd: f"Power save: {'on' if wifi['saves'] else 'off'}\n" if cmd[0] == "iw" else "")
    monkeypatch.setattr(block.shutil, "which", lambda name, **k: f"/usr/bin/{name}" if name in ("iw", "nmcli") else None)
    return wifi, ran


def values(tmp_path):
    return {n: (tmp_path / "proc/sys/net" / n).read_text().split() for n in SMALL}


@LINUX
def test_settings_come_and_go(tmp_path, monkeypatch):
    wifi, ran = machine(tmp_path, monkeypatch)
    first = values(tmp_path)
    block.command(["net", "wifi", "buffers", "bbr", "mtu"])
    now = values(tmp_path)
    assert now["ipv4/tcp_rmem"] == ["4096", "131072", "33554432"] and now["ipv4/tcp_wmem"] == ["4096", "16384", "16777216"] and now["core/rmem_max"] == ["7500000"]
    assert now["core/wmem_max"] == ["212992"] and now["ipv4/tcp_congestion_control"] == ["bbr"] and now["ipv4/tcp_mtu_probing"] == ["1"] and not wifi["saves"]
    assert set(block.read_options()["net"]) == set(block.TUNING) and block.wifi_kept() and ("systemctl", "enable", "sysnet-block.service") in ran
    for name, text in SMALL.items():                                   # a restart: the kernel starts with its own values
        (tmp_path / "proc/sys/net" / name).write_text(text)
    wifi["saves"] = True
    block.command(["apply"])
    assert values(tmp_path) == now and not wifi["saves"]
    block.command(["net", "bbr"])                                      # only this one stays
    assert values(tmp_path) == {**first, "ipv4/tcp_congestion_control": ["bbr"]} and wifi["saves"] and not block.wifi_file().exists()
    block.command(["net", "off"])
    assert values(tmp_path) == first and not (tmp_path / "var/lib/sysnet").exists() and not block.helper_file().exists()


@LINUX
def test_reset_leaves_nothing_and_foreign_values_stay(tmp_path, monkeypatch):
    wifi, _ = machine(tmp_path, monkeypatch)
    block.command(["net", "buffers", "bbr", "wifi"])
    (tmp_path / "proc/sys/net/ipv4/tcp_congestion_control").write_text("reno")        # somebody else changed it meanwhile
    block.command(["reset"])
    assert values(tmp_path)["ipv4/tcp_congestion_control"] == ["reno"] and values(tmp_path)["core/rmem_max"] == ["212992"]
    assert not [p for p in tmp_path.rglob("*") if p.is_file() and "proc" not in p.parts] and wifi["saves"]


@LINUX
def test_larger_values_are_never_lowered(tmp_path, monkeypatch):
    machine(tmp_path, monkeypatch, saving=False, **{"core/rmem_max": "90000000", "ipv4/tcp_rmem": "4096 131072 67108864"})
    block.command(["net", "buffers", "wifi"])
    assert values(tmp_path)["core/rmem_max"] == ["90000000"] and values(tmp_path)["ipv4/tcp_rmem"][-1] == "67108864"
    assert block.read_options()["net"]["wifi"] == "off"                # it was off before, so undoing does not switch it on
    block.command(["net", "off"])
    assert values(tmp_path)["core/rmem_max"] == ["90000000"] and values(tmp_path)["ipv4/tcp_wmem"][-1] == "4194304"
    assert not block.wifi_saves("wlan0")


@LINUX
def test_the_file_of_older_versions_is_taken_over(tmp_path, monkeypatch):
    wifi, _ = machine(tmp_path, monkeypatch, saving=False)
    block.wifi_file().parent.mkdir(parents=True)
    block.wifi_file().write_text("[connection]\nwifi.powersave = 2\n")  # from the command in the old report
    block.command(["reset"])
    assert block.wifi_file().exists()                                  # typed by the user, so not ours to remove
    block.command(["net", "off"])
    assert not block.wifi_file().exists() and wifi["saves"]
    block.wifi_file().write_text("[connection]\nwifi.powersave = 3\n")
    block.command(["net", "off"])
    assert block.wifi_file().exists()


@LINUX
def test_a_failed_change_goes_back(tmp_path, monkeypatch):
    machine(tmp_path, monkeypatch)
    first, real = values(tmp_path), block.turn
    monkeypatch.setattr(block, "turn", lambda n, v: (_ for _ in ()).throw(block.Failed("no")) if v == "bbr" else real(n, v))
    with pytest.raises(block.Failed):
        block.command(["net", "buffers", "bbr"])
    assert values(tmp_path) == first and block.read_options()["net"] == {}


@LINUX
@pytest.mark.parametrize("args", [["net"], ["net", "all"], ["net", "bbr", "bbr"], ["net", "off", "bbr"], ["net", "../core"], ["net", "-h"], ["net", "bbr;id"]])
def test_nonsense_is_refused(tmp_path, monkeypatch, args):
    machine(tmp_path, monkeypatch)
    first = values(tmp_path)
    with pytest.raises((block.Failed, ValueError)):
        block.command(args)
    assert values(tmp_path) == first and not (tmp_path / "var").exists()


def test_damaged_options_are_left_out(tmp_path):
    f = tmp_path / "options.json"
    for bad in ([], "x", 5, {"wifi": "maybe"}, {"bbr": "a b"}, {"bbr": "x\n"}, {"mtu": 1}, {"buffers": {"../../kernel/core_pattern": "1"}}, {"buffers": {"core/rmem_max": "1 2 3 4"}},
                {"buffers": {"core/rmem_max": 7}}, {"buffers": "1"}, {"other": "on"}):
        f.write_text(json.dumps({"view": 1000, "net": bad}))
        assert block.read_options(f)["net"] == {}, bad
    f.write_text(json.dumps({"net": {"bbr": "cubic", "x": "y", "buffers": {"core/rmem_max": "212992"}}}))
    assert block.read_options(f)["net"] == {"buffers": {"core/rmem_max": "212992"}, "bbr": "cubic"}


# -- what is set now

def test_words_of_other_programs():
    assert boost.fields(r"yes:My\:Net\\:5180 MHz:70") == ["yes", "My:Net\\", "5180 MHz", "70"] and boost.fields("no::2412 MHz:3") == ["no", "", "2412 MHz", "3"]
    assert boost.parse_active(f"x:802-3-ethernet\n{ID}:802-11-wireless\n") == ID and boost.parse_active("--help:802-11-wireless\n") == ""
    home = "yes:Home:2437 MHz:80\nno:Home:5180 MHz:{}\nno:Other:5200 MHz:99\n"
    assert boost.parse_scan(home.format(62)) == {"ghz": 2.4, "near": True} and boost.parse_scan(home.format(20)) == {"ghz": 2.4, "near": False}
    assert boost.parse_scan("yes:Home:5500 MHz:80") == {"ghz": 5, "near": True} and boost.parse_scan("yes:H:6115 MHz:80")["ghz"] == 6 and boost.parse_scan("") == {}
    for text, want in (("Technology: NORDLYNX\nFirewall: enabled", "nordlynx"), ("Protocol: OpenVPN UDP\n", "openvpn_udp"), ("\r-\r  \rTechnology: OPENVPN\n", "openvpn"),
                       ("Protocol: $(id)\n", ""), ("You are not logged in.", "")):
        assert boost.parse_nord(text) == want, text
    assert boost.parse_plan("... 0x00000000\n... 0x00000002\n") == [0, 2] and boost.parse_plan("0x00000064 0x00000064") is None and boost.parse_plan("") is None


class Desk:
    """NetworkManager, NordVPN and the energy profile of a pretend computer"""

    def __init__(self, monkeypatch, **state):
        self.state, self.ran, self.broken = {"band": "", "nord": "OPENVPN", "energy": "power-saver", **state}, [], ()
        monkeypatch.setattr(boost, "run", self.run)
        monkeypatch.setattr(boost, "do", self.do)
        monkeypatch.setattr(boost.shutil, "which", lambda name, **k: "/usr/bin/" + name)
        monkeypatch.setattr(boost.probe, "link_info", lambda: {"kind": "wifi", "ghz": 2.4, "weak": False})
        monkeypatch.setattr(boost, "ROOT", block.TUNING)
        monkeypatch.setattr(boost, "WIN", False)
        monkeypatch.setattr(boost, "LINUX", True)

    def run(self, *cmd, timeout=4):
        if cmd[0] == "nordvpn":
            return f"Technology: {self.state['nord']}\n"
        if cmd[0] == "busctl":
            return f's "{self.state["energy"]}"\n' if "hadess" in cmd[3] else ""
        if "--active" in cmd:
            return f"{ID}:802-11-wireless\n"
        return "yes:Home:2437 MHz:80\nno:Home:5180 MHz:62\n" if "list" in cmd else self.state["band"] + "\n"

    def do(self, *cmd, timeout=20):
        self.ran.append(cmd)
        if any(b in cmd for b in self.broken):
            return False, "broken"
        if cmd[0] == "busctl":
            self.state["energy"] = cmd[-1]
        elif cmd[0] == "nordvpn":
            self.state["nord"] = cmd[-1].upper()
        elif "modify" in cmd:
            self.state["band"] = cmd[-1]
        return True, ""


@LINUX
def test_the_look_and_the_user_settings(tmp_path, monkeypatch):
    machine(tmp_path, monkeypatch)
    desk, before = Desk(monkeypatch), {}
    found = boost.look(before)
    assert [(i.key, i.state, i.advised) for i in found.items] == [
        ("wifi", "off", True), ("band", "off", True), ("nord", "off", True), ("energy", "off", True), ("buffers", "off", True), ("bbr", "off", False), ("mtu", "off", False)]
    for key in ("nord", "energy", "band"):
        assert boost.change(key, True, before, found.wifi_id) == (True, "")
    assert desk.state == {"band": "a", "nord": "NORDLYNX", "energy": "balanced"} and before == {"nord": "openvpn", "energy": "power-saver", "band:" + ID: ""}
    assert {i.key: i.state for i in boost.look(before).items if i.key in ("band", "nord", "energy")} == dict.fromkeys(("band", "nord", "energy"), "on")
    assert {i.key: i.state for i in boost.look({}).items if i.key in ("band", "nord", "energy")} == dict.fromkeys(("band", "nord", "energy"), "fine")
    for key in ("nord", "energy", "band"):
        assert boost.change(key, False, before, found.wifi_id)[0]
    assert desk.state == {"band": "", "nord": "OPENVPN", "energy": "power-saver"} and before == {}


@LINUX
def test_wifi_comes_back_when_the_other_band_fails(tmp_path, monkeypatch):
    machine(tmp_path, monkeypatch)
    desk, before = Desk(monkeypatch), {}
    desk.broken = ("up",)
    assert boost.change("band", True, before, ID) == (False, "broken")
    assert desk.state["band"] == "" and before == {} and [c for c in desk.ran if "up" in c].__len__() == 2
    assert not boost.change("band", True, before, "--help")[0] and not boost.change("rm", True, before, ID)[0]
    assert boost.change("nord", False, {"nord": "--evil"}, "") == (True, "") and desk.state["nord"] == "OPENVPN"


def test_windows(monkeypatch):
    plan, word = [0, 2], ["Disabled"]

    def powercfg(*args):
        if args[0] == "/qh":
            return True, f"Index: 0x{plan[0]:08x}\nIndex: 0x{plan[1]:08x}"
        if args[0].startswith("/set") and "valueindex" in args[0]:
            plan["dc" in args[0]] = int(args[-1])
        return True, ""

    def powershell(command, timeout=20):
        if "Start-Process" in command:
            word[0] = command.split("autotuninglevel=")[1].split("'")[0].capitalize()
        return word[0]
    monkeypatch.setattr(boost.cpulimit, "powercfg", powercfg)
    monkeypatch.setattr(boost, "powershell", powershell)
    monkeypatch.setattr(boost.probe, "tool_path", lambda name, *a: name)
    monkeypatch.setattr(boost.probe, "link_info", lambda: {"kind": "wifi"})
    monkeypatch.setattr(boost, "WIN", True)
    before = {}
    assert [(i.key, i.state, i.advised) for i in boost.look(before).items] == [("wifi", "off", True), ("window", "off", True)]
    assert boost.change("wifi", True, before)[0] and boost.change("window", True, before)[0]
    assert plan == [0, 0] and word == ["Normal"] and before == {"wifi": [0, 2], "window": "Disabled"}
    assert [i.state for i in boost.look(before).items] == ["on", "on"]
    assert boost.change("wifi", False, before)[0] and boost.change("window", False, before)[0]
    assert plan == [0, 2] and word == ["Disabled"] and before == {}
    boost.change("window", False, {"window": "x'; calc"})
    assert word == ["Normal"]


# -- did it help?

def test_effect():
    now = datetime(2027, 1, 1, 12)

    def e(hours, down, up=30.0, vpn=False, kind="wifi"):
        return {"time": (now + timedelta(hours=hours)).isoformat(), "down": down, "up": up, "vpn": vpn, "link": {"kind": kind}}
    past = [e(-400, 500), e(-9, 50), e(-8, 52), e(-7, 90, vpn=True), e(-6, 48), e(-5, 300, kind="cable")]
    assert boost.effect([], now) == boost.Effect() and boost.effect(past, now).after is None
    one = boost.effect([*past, e(1, 75)], now)
    assert one.before == {"down": 50, "up": 30, "n": 3} and one.down == 50 and one.verdict == ""
    assert boost.effect([*past, e(1, 75), e(2, 77)], now).verdict == "better"
    assert boost.effect([*past, e(1, 52), e(2, 50)], now).verdict == "same"
    assert boost.effect([*past, e(1, 75, 20), e(2, 77, 20)], now).verdict == "worse"
    other = boost.effect([*past[:3], e(1, 75, vpn=True)], now)
    assert other.before is None and other.after["n"] == 1 and other.verdict == ""
    assert boost.hints({"kind": "cable", "mbps": 100}, True) == ["t_port", "t_vpn"] and boost.hints({}, None) == []


def test_what_is_written_down_is_checked_again(tmp_path):
    b = store.Boosts(tmp_path)
    assert b.changed is None and b.before == {}
    b.before["nord"] = "openvpn"
    b.note(datetime(2027, 1, 1, 12))
    again = store.Boosts(tmp_path)
    assert again.before == {"nord": "openvpn"} and again.changed == datetime(2027, 1, 1, 12)
    for bad in ("[]", '{"before": 5, "changed": "x"}', "{", '{"changed": 7}'):
        (tmp_path / "boost.json").write_text(bad)
        assert store.Boosts(tmp_path).before == {} and store.Boosts(tmp_path).changed is None


# -- the window

@LINUX
def test_the_window(tmp_path, monkeypatch):
    from sysnet.boostwindow import BoostWindow
    _, _ = machine(tmp_path, monkeypatch)
    desk = Desk(monkeypatch)
    w = make(tmp_path)
    asked, told = [], []

    def root_step(*args, after=None):
        asked.append(args)
        block.command(list(args))
        after(True)
    monkeypatch.setattr(w, "root_step", root_step)
    monkeypatch.setattr(A.QMessageBox, "warning", lambda *a: told.append(a[-1]))

    def settle(page):
        for _ in range(400):
            A.QApplication.processEvents()
            if not (page.busy or page.waiting):
                return
            threading.Event().wait(0.01)
        raise AssertionError("still busy")
    p = BoostWindow(w).page
    settle(p)
    assert len(p.cards) == 7 and p.pick.isEnabled() and not p.apply.isEnabled() and not p.undo.isEnabled() and p.head.text() == T["o_found"].format(n=5)
    p.choose()
    assert p.apply.isEnabled() and not p.pick.isEnabled()
    desk.broken = ("nordvpn",)
    p.carry_out()
    settle(p)
    assert asked == [("net", "wifi", "buffers")] and len(told) == 1 and "broken" in told[0] and [c[0] for c in desk.ran][-1] == "nmcli"
    states = {c.item.key: c.item.state for c in p.cards}
    assert states == {"wifi": "on", "band": "on", "nord": "off", "energy": "on", "buffers": "on", "bbr": "off", "mtu": "off"}
    assert store.Boosts(tmp_path).before == {"energy": "power-saver", "band:" + ID: ""} and w.boosts.changed
    assert T["o_need"] in p.effect.text()
    desk.broken = ()
    p.undo_all()
    settle(p)
    assert asked[-1] == ("net", "off") and desk.state == {"band": "", "nord": "OPENVPN", "energy": "power-saver"} and not p.undo.isEnabled()

    def refused(*args, after=None):                                    # no password: nothing else is changed either
        after(False)
    monkeypatch.setattr(w, "root_step", refused)
    p.choose()
    p.carry_out()
    settle(p)
    assert desk.state["energy"] == "power-saver" and {c.item.state for c in p.cards} == {"off"}
    for lang in LANGUAGES:
        T.set(lang)
        monkeypatch.setattr(boost, "look", lambda *_: boost.Look([boost.Item(k, "off", True) for k in boost.ORDER], {"kind": "wifi", "weak": True}))
        q = BoostWindow(w).page
        settle(q)
        assert len(q.cards) == len(boost.ORDER) and T["t_signal"] in q.hints.text()
    T.set("en")
