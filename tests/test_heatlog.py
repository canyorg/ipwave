"""Temperature record and its report"""
from datetime import datetime

from sysnet import heatlog, sysinfo


def test_counts_time_and_survives_a_restart(tmp_path):
    now = [datetime(2026, 11, 30, 23, 55).timestamp()]
    log = heatlog.HeatLog(tmp_path, lambda: now[0])
    log.add(60)                                      # the first one only starts the clock
    for _ in range(120):                             # ten minutes, across midnight and into another month
        now[0] += 5
        log.add(60 if now[0] % 10 else 90)
    log.save()
    log = heatlog.HeatLog(tmp_path, lambda: now[0])
    total, parts = log.report(1, 600)
    assert (total.seconds, total.mean, total.low, total.high) == (600, 75, 60, 90)
    assert total.spent == [0, 0, 300, 0, 0, 300] and len(parts) == 2
    now[0] += 3 * 86400
    assert log.report(1, 600)[0].seconds == 0 and log.report(7, 86400)[0].seconds == 600
    days = log.report(7, 86400)[1]
    assert [datetime.fromtimestamp(d.start).strftime("%d %H") for d in days] == ["30 00", "01 00"]
    log.clear()
    assert log.report(365, 86400)[0].seconds == 0


def test_sleep_and_missing_sensor_do_not_count(tmp_path):
    now = [1_800_000_000.0]
    log = heatlog.HeatLog(tmp_path, lambda: now[0])
    log.add(50)
    now[0] += 7200
    log.add(50)
    now[0] += 5
    log.add(None)
    assert log.report(1, 600) [0].seconds == 0
    log.save()
    assert not (tmp_path / "heat").exists()


def test_bands():
    assert [heatlog.band(t) for t in (20, 50, 69.9, 80, 89, 90, 104)] == [0, 1, 2, 4, 4, 5, 5]


def test_long_heat_ignores_short_dips():
    now = [0.0]
    g = sysinfo.LongHeat(90, lambda: now[0])

    def run(temps, minutes):
        rang = 0
        for i in range(int(minutes * 12)):
            now[0] += 5
            rang += g.update(temps[i % len(temps)])
        return rang
    assert run([60], 30) == 0
    assert run([86, 88, 85, 87, 72], 9) == 0         # not long enough yet
    assert run([86, 88, 85, 87, 72], 8) == 1
    assert run([86], 120) == 0                       # said once, never cooled down
    assert run([60], 15) == 0 and run([86], 20) == 1
    assert sysinfo.LongHeat(0, lambda: now[0]).update(100) is False
