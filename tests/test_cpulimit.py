"""Highest speed of the processor: root part, Windows and the page for it"""
import json
import os
import sys

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from sysnet import block, cpulimit
from sysnet.i18n import LANGUAGES, T
from test_app import A, make

LINUX = pytest.mark.skipif(sys.platform != "linux", reason="the root part only exists on Linux")


def machine(tmp_path, monkeypatch, intel=True, cores=2):
    """A computer in a folder; returns (the limit file or the folders of the cores, commands that were started)"""
    base, ran = tmp_path / "sys/devices/system/cpu", []
    for i in range(cores):
        p = base / f"cpufreq/policy{i}"
        p.mkdir(parents=True)
        (p / "cpuinfo_max_freq").write_text("4900000\n")
        (p / "cpuinfo_min_freq").write_text("1400000\n")
        (p / "scaling_max_freq").write_text("4900000\n")
    if intel:
        (base / "intel_pstate").mkdir()
        (base / "intel_pstate/max_perf_pct").write_text("100\n")
        (base / "intel_pstate/no_turbo").write_text("0\n")
    monkeypatch.setattr(block, "ROOT", tmp_path)
    monkeypatch.setattr(block, "tool", lambda *a, **k: ran.append(a) or True)
    monkeypatch.setattr(block.shutil, "which", lambda *a, **k: None)
    monkeypatch.setattr(cpulimit, "WIN", False)
    return base, ran


@LINUX
def test_the_limit_stays_and_goes(tmp_path, monkeypatch):
    base, ran = machine(tmp_path, monkeypatch)
    limit, unit = base / "intel_pstate/max_perf_pct", tmp_path / "etc/systemd/system/sysnet-block.service"
    block.command(["cpu", "70"])
    assert limit.read_text() == "70" and block.read_options()["cpu"] == cpulimit.state().kept == cpulimit.now() == 70
    assert "apply" in unit.read_text() and ("systemctl", "enable", "sysnet-block.service") in ran and block.helper_file().exists()
    assert not (tmp_path / "etc/systemd/system/sysnet-view.service").exists()
    limit.write_text("100\n")                        # a restart, or another program
    ran.clear()
    block.command(["apply"])
    assert limit.read_text() == "70" and not ran     # nothing else is touched every minute
    block.command(["cpu", "85"])
    assert limit.read_text() == "85" and cpulimit.state().kept == 85
    block.command(["cpu", "off"])
    assert limit.read_text() == "100" and not unit.exists() and not block.helper_file().exists() and not block.options_file().exists()
    limit.write_text("60")                           # set by hand
    block.command(["cpu", "off"])
    assert limit.read_text() == "100"


@LINUX
def test_reset_and_other_settings_leave_it_right(tmp_path, monkeypatch):
    base, _ = machine(tmp_path, monkeypatch)
    limit = base / "intel_pstate/max_perf_pct"
    block.command(["cpu", "50"])
    block.command(["view", "1000"])
    block.command(["kill", "nordlynx"])
    block.command(["kill", "off"])
    block.command(["view", "off"])
    assert limit.read_text() == "50" and block.read_options()["cpu"] == 50
    block.command(["reset"])
    assert limit.read_text() == "100" and not (tmp_path / "var/lib/sysnet").exists()


@LINUX
def test_the_full_view_is_not_disturbed(tmp_path, monkeypatch):
    _, ran = machine(tmp_path, monkeypatch)
    block.command(["view", "1000"])
    ran.clear()
    block.command(["cpu", "70"])
    assert ("systemctl", "restart", "sysnet-view.service") not in ran and block.read_options()["view"] == 1000
    block.helper_file().write_text("# an older one")
    block.command(["cpu", "75"])
    assert ("systemctl", "restart", "sysnet-view.service") in ran       # new code needs a new start


@LINUX
def test_the_view_leaves_no_table_behind(tmp_path, monkeypatch):
    machine(tmp_path, monkeypatch)
    gone = []
    monkeypatch.setattr(block, "output", lambda *a: gone.append(a[-1]) or "")
    block.command(["view", "1000"])
    assert "KillMode=mixed" in (tmp_path / "etc/systemd/system/sysnet-view.service").read_text() and not gone
    block.command(["view", "off"])
    assert gone == ["sysnet_count", "sysnet_apps"]


@LINUX
def test_other_processors(tmp_path, monkeypatch):
    base, _ = machine(tmp_path, monkeypatch, intel=False)
    block.command(["cpu", "70"])
    assert [(p / "scaling_max_freq").read_text() for p in sorted(base.glob("cpufreq/policy*"))] == ["3430000"] * 2 and cpulimit.now() == 70
    block.command(["cpu", "20"])
    assert (base / "cpufreq/policy0/scaling_max_freq").read_text() == "1400000"      # never below what it can do
    block.command(["cpu", "off"])
    assert cpulimit.now() == 100


@LINUX
def test_a_computer_without_it(tmp_path, monkeypatch, capsys):
    machine(tmp_path, monkeypatch, intel=False, cores=0)
    assert cpulimit.now() is None and cpulimit.top_ghz() is None
    with pytest.raises(block.Failed):
        block.command(["cpu", "70"])
    assert not block.options_file().exists() and not block.helper_file().exists()
    block.options_file().parent.mkdir(parents=True)
    block.options_file().write_text(json.dumps({"view": None, "kill": [], "apps": [], "cpu": 70}))
    block.command(["apply"])                         # the same disk in another computer: blocks must still come back
    assert "cannot be limited" in capsys.readouterr().err


def test_a_damaged_setting_is_no_limit(tmp_path):
    f = tmp_path / "o.json"
    for text in ("", "[", "[]", '{"view": 1e999}', "[" * 99999, '{"off": 5}'):
        f.write_text(text)
        assert block.read_options(f) == block.NOTHING
    for bad in (5, 100, 1000, -1, "70", 70.5, True, None, [70], {"x": 1}):
        f.write_text(json.dumps({"view": 1000, "kill": [], "apps": [], "cpu": bad}))
        assert block.read_options(f) == {**block.NOTHING, "view": 1000}


@LINUX
def test_automatic_limit(tmp_path, monkeypatch):
    base, ran = machine(tmp_path, monkeypatch)
    unit = tmp_path / "etc/systemd/system/sysnet-power.service"
    block.command(["cpu", "70"])
    block.command(["auto", "60", "100", "50"])
    assert block.read_options()["auto"] == {"battery": 60, "plugged": 100, "hot": 50} and block.read_options()["cpu"] is None
    assert unit.exists() and ("systemctl", "restart", "sysnet-power.service") in ran
    ran.clear()
    block.command(["view", "1000"])
    assert ("systemctl", "restart", "sysnet-power.service") not in ran and block.read_options()["auto"]
    block.command(["view", "off"])
    block.command(["cpu", "80"])                     # one value takes its place
    assert not unit.exists() and block.read_options()["auto"] is None and cpulimit.now() == 80
    block.command(["auto", "60", "100", "50"])
    block.command(["auto", "off"])
    assert cpulimit.now() == 100 and not block.options_file().exists() and not block.helper_file().exists()


def test_which_limit_counts():
    p = block.Profile({"battery": 60, "plugged": 100, "hot": 50})
    assert p.target(True, 70, 0) == 100 and p.target(False, 70, 3) == 60
    assert p.target(True, 95, 6) == 100              # a short peak is not enough
    assert p.target(True, 95, 9) == 50
    assert p.target(True, 70, 12) == 50 and p.target(True, 80, 80) == 50       # not at once, and only when really cool
    assert p.target(True, 74, 83) == 100
    assert p.target(True, None, 90) == 100
    assert block.Profile({"battery": 30, "plugged": 100, "hot": 50}).target(False, 99, 0) == 30


@LINUX
def test_plugged_in_and_heat(tmp_path, monkeypatch):
    monkeypatch.setattr(block, "ROOT", tmp_path)
    power = tmp_path / "sys/class/power_supply"

    def supply(name, **files):
        (power / name).mkdir(parents=True, exist_ok=True)
        for k, v in files.items():
            (power / name / k).write_text(v + "\n")
    assert block.plugged_in() and block.cpu_heat() is None                 # a desktop computer
    supply("BAT0", type="Battery", status="Discharging")
    assert not block.plugged_in()
    supply("mouse", type="Battery", scope="Device", status="Discharging")
    supply("AC", type="Mains", online="0")
    supply("ucsi", type="USB", online="1")
    assert block.plugged_in()
    supply("ucsi", online="0")
    assert not block.plugged_in()
    hw = tmp_path / "sys/class/hwmon/hwmon3"
    hw.mkdir(parents=True)
    (hw / "name").write_text("coretemp\n")
    (hw / "temp1_input").write_text("91000\n")
    assert block.cpu_heat() == 91


@LINUX
def test_battery_stops_earlier(tmp_path, monkeypatch):
    machine(tmp_path, monkeypatch)
    with pytest.raises(block.Failed):
        block.command(["charge", "80"])
    assert not block.options_file().exists() and block.charge_now() is None
    b = tmp_path / "sys/class/power_supply/BAT0"
    b.mkdir(parents=True)
    start, end = b / "charge_control_start_threshold", b / "charge_control_end_threshold"
    start.write_text("96\n")
    end.write_text("100\n")
    block.command(["charge", "80"])
    assert (start.read_text(), end.read_text()) == ("75", "80") and block.read_options()["charge"] == 80
    end.write_text("100")                            # the desktop changed it
    block.command(["apply"])
    assert end.read_text() == "80"
    for bad in ("49", "96", "100", "x", "8 0"):
        with pytest.raises(block.Failed):
            block.command(["charge", bad])
    block.command(["reset"])
    assert (start.read_text(), end.read_text()) == ("0", "100") and not (tmp_path / "var/lib/sysnet").exists()


@LINUX
def test_services_at_the_start(tmp_path, monkeypatch):
    _, ran = machine(tmp_path, monkeypatch)
    for bad in ("sshd.service", "NetworkManager.service", "--now", "../x", ""):
        with pytest.raises(block.Failed):
            block.command(["boot", "off", bad])
    assert not ran
    block.command(["boot", "off", "ModemManager.service"])
    assert ("systemctl", "disable", "ModemManager.service") in ran and block.read_options()["off"] == ["ModemManager.service"]
    block.command(["reset"])
    assert ("systemctl", "enable", "ModemManager.service") in ran and not block.options_file().exists()


def test_windows(monkeypatch):
    text = """GUID du mode de gestion : 381b4222-f694-41f0-9685-ff5bb260df2e  (Ausbalanciert)
      Minimal mögliche Einstellung: 0x00000000
      Maximal mögliche Einstellung: 0x00000064
      Möglicher Einstellungszuwachs: 0x00000001
    Index der aktuellen Wechselstromeinstellung: 0x00000064
    Index der aktuellen Gleichstromeinstellung: 0x00000046"""
    assert cpulimit.parse_powercfg(text) == (100, 70)
    assert cpulimit.parse_powercfg("") is None and cpulimit.parse_powercfg("0x00000064") is None and cpulimit.parse_powercfg("0x000000ff 0x00000064") is None
    asked = []
    monkeypatch.setattr(cpulimit, "WIN", True)
    monkeypatch.setattr(cpulimit, "powercfg", lambda *a: asked.append(a) or (True, text))
    assert cpulimit.now() == 70 and cpulimit.state().auto == {"plugged": 100, "battery": 70} and cpulimit.set_windows(70) == (True, "")
    assert [a[0] for a in asked[-3:]] == ["/setacvalueindex", "/setdcvalueindex", "/setactive"] and asked[-2][-1] == "70"
    assert cpulimit.set_windows(100, 60)[0] and [a[-1] for a in asked[-3:-1]] == ["100", "60"]
    asked.clear()
    assert not cpulimit.set_windows(0)[0] and not cpulimit.set_windows(101)[0] and not asked


@LINUX
def test_the_page(tmp_path, monkeypatch):
    base, _ = machine(tmp_path, monkeypatch)
    limit, asked = base / "intel_pstate/max_perf_pct", []
    w = make(tmp_path)
    try:
        for code in LANGUAGES:
            w.set_language(code)
            w.show_system()
            s = w._system_window
            s.load_report.limit.click()
            assert s.tabs.currentWidget() is s.limit_page
            s.grab()
        p = s.limit_page
        assert p.state.text() == T["l_none"] and not p.apply.isEnabled() and not p.off.isEnabled() and not p.more.isEnabled()
        monkeypatch.setattr(block, "ask_root", lambda *a: asked.append(a) or (False, ""))       # password window closed
        p.presets[1].click()
        p.less.click()
        assert p.wanted() == 65 and p.apply.isEnabled() and "3.2" in p.speed.text() and "echo 65 " in p.command.text()
        assert limit.read_text().strip() == "100"            # moving alone changes nothing
        p.apply.click()
        assert p.waiting and not p.apply.isEnabled() and not p.slider.isEnabled()
        settle(w, p)
        assert asked == [("cpu", "65")] and p.wanted() == 65 and p.state.text() == T["l_none"]
        monkeypatch.setattr(block, "ask_root", lambda *a: block.command(list(a)) or (True, ""))
        p.apply.click()
        settle(w, p)
        assert limit.read_text() == "65" and p.state.text() == T["l_kept"].format(n=T.percent(65)) and not p.apply.isEnabled()
        limit.write_text("100")
        s.look_again()
        assert p.state.text() == T["l_changed"].format(n=T.percent(65), now=T.percent(100)) and p.apply.isEnabled()
        p.off.click()
        settle(w, p)
        assert p.state.text() == T["l_none"] and p.wanted() == 100
        limit.write_text("70")                               # by hand, in a terminal
        s.look_again()
        assert p.state.text() == T["l_strange"].format(n=T.percent(70)) and p.wanted() == 70 and p.apply.isEnabled()
    finally:
        T.set("en")


def settle(w, p):
    import time
    end = time.time() + 5
    while p.waiting and time.time() < end:
        A.QApplication.processEvents()
        time.sleep(0.01)
    assert not p.waiting


def test_reports_as_text_and_file(tmp_path, monkeypatch):
    monkeypatch.setattr(cpulimit, "now", lambda: 70)
    w = make(tmp_path)
    clock = [A.time.time() - 7200]
    for log in (w.heat_log, w.load_log):
        log._clock = lambda: clock[0]
    while clock[0] < A.time.time() - 5:
        clock[0] += 5
        w.heat_log.add(66)
        w.load_log.add(20 if clock[0] % 900 < 600 else 95)
    try:
        for code in LANGUAGES:
            w.set_language(code)
            w.show_system()
            r = w._system_window.load_report
            w._system_window.tabs.setCurrentIndex(2)
            for i in range(4):
                r.period.setCurrentIndex(i)
                r.grab()
                assert T.percent(95) in r.facts.text() and r.verdict.text() == T["c_busy"] and r.chart.parts
                assert T.percent("25–50") in [n for n, _ in r.scale.bands()]
            text = r.text()
            assert T["c_use"] in text and "66 °C" in text and T.percent(70) in text
            w._system_window.tabs.setCurrentIndex(1)
            assert w._system_window.report.period.currentIndex() == 3        # one period for both
        r.write(tmp_path / "a", True)
        r.write(tmp_path / "b.csv")
        r.write(tmp_path / "sysnet-processor.csv", True)
        assert json.loads((tmp_path / "a.json").read_text())["processor_limit_percent"] == 70 and (tmp_path / "sysnet-processor.json").exists()
        assert (tmp_path / "b.csv").read_text().startswith("time,")
        monkeypatch.setattr(A.QMessageBox, "question", lambda *a, **k: A.QMessageBox.StandardButton.Yes)
        r.clear()
        assert not r.facts.text() and w.heat_log.report(1, 600)[0].seconds
        assert w.ai_load() is None and w.ai_heat()["highest"] == 66
    finally:
        T.set("en")
