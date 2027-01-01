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


def test_use_of_the_processor_and_both_as_a_file(tmp_path):
    import csv
    import io
    import json
    now = [datetime(2026, 11, 30, 12, 0).timestamp()]
    heat, load = heatlog.HeatLog(tmp_path, lambda: now[0]), heatlog.load_log(tmp_path, lambda: now[0])
    for i in range(241):
        now[0] += 5
        load.add(0 if i % 2 else 100)
        heat.add(70 if i < 100 else None)            # the sensor is gone later
    for log in (heat, load):
        log.save()
    load = heatlog.load_log(tmp_path, lambda: now[0])
    (total, parts), warm = load.report(1, 600), heat.report(1, 600)
    assert (total.seconds, total.mean, total.low, total.high) == (1200, 50, 0, 100) and total.spent == [600, 0, 0, 0, 0, 600]
    assert (tmp_path / "load").stat().st_mode & 0o077 == 0 or heatlog.os.name == "nt"
    rows = list(csv.DictReader(io.StringIO(heatlog.to_csv([parts, warm[1], [], []]))))
    assert len(rows) == len(parts) and rows[0]["cpu_average_percent"] and rows[0]["fan_average_rpm"] == "" and rows[0]["temperature_highest_c"] == "70" and rows[-1]["temperature_highest_c"] == ""
    nothing = (heatlog.Part(), [])
    data = json.loads(heatlog.to_json([(total, parts), warm, nothing, nothing], 1, processor="i7"))
    assert data["processor"] == "i7" and data["cpu_percent"]["hours_in_range"]["90 or more"] == 0.17 and data["points"][-1]["temperature_c"] is None
    assert json.loads(heatlog.to_json([nothing] * 4, 1))["cpu_percent"] is None
    assert heatlog.to_csv([[]] * 4).count("\n") == 1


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
