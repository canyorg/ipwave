"""Processor, battery, disks, processes"""
import subprocess
import sys
import time
from collections import namedtuple

import pytest

from sysnet import block, sysinfo

S = namedtuple("S", "label current high critical")


def supply(root, **files):
    d = root / files.pop("folder", "BAT0")
    d.mkdir()
    for k, v in {"type": "Battery", **files}.items():
        (d / k).write_text(f"{v}\n")


def test_threads_of_one_core_share_its_sensor():
    sensors = {"acpitz": [S("", 40, None, None)],
               "coretemp": [S("Package id 0", 65, 100, 100), S("Core 0", 64, 100, 100), S("Core 1", 59, 100, 100)]}
    assert sysinfo.temperatures(sensors, [0, 1, 0, 1]) == (65, [64, 59, 64, 59])
    assert sysinfo.temperatures({"k10temp": [S("Tctl", 71, None, None), S("Tccd1", 60, None, None)]}, [0, 1]) == (71, [71, 71])
    assert sysinfo.temperatures({}, [0]) == (None, [None])


@pytest.mark.parametrize("text,short", [("Intel(R) Core(TM) i7-10510U CPU @ 1.80GHz", "i7-10510U"),
                                        ("AMD Ryzen 7 5800U with Radeon Graphics", "Ryzen 7 5800U"),
                                        ("13th Gen Intel(R) Core(TM) i5-1340P", "i5-1340P"), ("", "")])
def test_cpu_names(text, short):
    assert sysinfo.short_cpu(text) == short


def test_battery_energy(tmp_path):
    supply(tmp_path, folder="AC", type="Mains")
    supply(tmp_path, folder="mouse", scope="Device", status="Discharging", capacity=3)
    assert sysinfo.read_battery(tmp_path) is None
    supply(tmp_path, status="Discharging", capacity=80, energy_now=32_000_000, energy_full=40_000_000, energy_full_design=50_000_000,
           power_now=8_000_000, cycle_count=312)
    b = sysinfo.read_battery(tmp_path)
    assert (b.percent, b.state, b.hours, b.watts, b.health, b.cycles) == (80, "discharging", 4, 8, 80, 312)
    (tmp_path / "BAT0/status").write_text("Charging")
    assert sysinfo.read_battery(tmp_path).hours == 1
    (tmp_path / "BAT0/status").write_text("Not charging")
    b = sysinfo.read_battery(tmp_path)
    assert b.state == "full" and b.hours is None


def test_battery_charge_and_two_of_them(tmp_path):
    supply(tmp_path, status="Discharging", capacity=50, charge_now=2_000_000, charge_full=4_000_000, charge_full_design=5_000_000,
           current_now=1_000_000, voltage_now=10_000_000)
    b = sysinfo.read_battery(tmp_path)
    assert (b.percent, b.hours, b.health, b.watts) == (50, 2, 80, 10)
    supply(tmp_path, folder="BAT1", status="Unknown", capacity=100, energy_now=40_000_000, energy_full=40_000_000, energy_full_design=50_000_000)
    b = sysinfo.read_battery(tmp_path)
    assert (b.percent, b.hours, b.state) == (75, 6, "discharging")


def test_time_left_does_not_jump():
    power = iter([10.0, 30.0])
    w = sysinfo.BatteryWatch(lambda: sysinfo.Battery(50, "discharging", watts=next(power), full_wh=40))
    assert w.look().hours == 2 and 1.5 < w.look().hours < 2


def test_heat_alarm_rings_once():
    now = [0.0]
    g = sysinfo.HeatGuard(90, lambda: now[0])

    def run(temp, seconds):
        rang = 0
        for _ in range(int(seconds / 5)):
            now[0] += 5
            rang += g.update(temp)
        return rang
    assert run(95, 10) == 0 and run(80, 5) == 0            # a short peak is normal
    assert run(95, 2000) == 1
    assert run(88, 60) == 0 and run(95, 1000) == 0         # never really cooled down
    assert run(70, 10) == 0 and run(95, 30) == 1
    assert run(None, 10) == 0
    g.limit = 0
    assert run(99, 1000) == 0


def test_this_computer():
    r = sysinfo.Reader()
    r.look(True)
    time.sleep(0.4)
    k = r.look(True)
    assert len(k.cores) == len(k.core_temps) and 0 <= k.cpu <= 100 and k.memory.total and k.disks
    assert any(p.mine for p in k.processes) and all(0 <= p.cpu <= 100 for p in k.processes)
    assert sysinfo.busiest(k.processes)[0]
    names = [g.name for g in sysinfo.group(k.processes)]
    assert len(names) == len(set(names))


def test_ends_only_the_process_that_was_meant():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        q = next(x for x in sysinfo.ProcessWatch().look() if x.pid == p.pid)
        old = sysinfo.Process(p.pid, "x", start=q.start - 100)
        assert sysinfo.end(old) == "" and p.poll() is None         # an older one with the same number
        if block.supported():
            ticks = sysinfo.start_ticks(p.pid)
            for wrong in ((p.pid, "1"), (1, sysinfo.start_ticks(1)), (999_999_999, "1")):
                with pytest.raises(block.Failed):
                    block.end_process(*wrong, True)
            assert p.poll() is None
            block.end_process(p.pid, ticks, False)
        else:
            assert sysinfo.end(q) == ""
        p.wait(10)
        assert sysinfo.end(q) == ""
    finally:
        p.kill()


def test_a_worn_battery_that_claims_to_be_new():
    B = sysinfo.Battery
    assert not B(99, health=100, cycles=1242, new_wh=51).believable and B(99, health=100, cycles=1242).real_health is None
    assert B(99, health=100, cycles=40).real_health == 100 and B(99, health=71, cycles=1242).real_health == 71
    assert B(99, health=100, cycles=1242, new_wh=50, measured=30).real_health == 60


def test_measures_what_the_battery_delivers(tmp_path):
    now = [0.0]
    t = sysinfo.BatteryTest(tmp_path, lambda: now[0])

    def drain(points, watts, wh):
        """The percentage falls by so many points while so much energy is used"""
        steps = round(wh / watts * 360)
        for _ in range(steps):
            now[0] += 10
            level[0] -= points / steps
            t.add(sysinfo.Battery(level[0], "discharging", drain=watts))
    level = [100.0]
    t.add(sysinfo.Battery(100, "discharging", drain=10))
    drain(60, 10, 30)                                     # the meter believes in 50 Wh
    now[0] += 7200
    level[0] -= 5                                         # used during sleep: not counted
    t.add(sysinfo.Battery(level[0], "discharging", drain=10))
    t.save_if(True)
    t = sysinfo.BatteryTest(tmp_path, lambda: now[0])     # restarted in between
    t.add(sysinfo.Battery(level[0], "discharging", drain=10))
    drain(30, 10, 3)                                      # and suddenly falls
    assert t.capacity is None
    t.add(sysinfo.Battery(level[0], "charging"))
    assert abs(t.capacity - 100 * 33 / 90) < 0.5
    level[0] = 100
    t.add(sysinfo.Battery(100, "discharging", drain=10))
    drain(30, 10, 15)
    t.add(sysinfo.Battery(70, "charging"))                # too short to say anything
    assert len(t.runs) == 1
