import os
import stat
from datetime import date

from sysnet import conns, traffic
from sysnet.conns import Flow, Snapshot

BRAVE = Flow("brave", "TCP", "1.1.1.1", 443, 1000.0, 100.0)


def snap(*flows, unseen=None, seconds=10):
    return Snapshot(list(flows), "", True, seconds, unseen or {})


def test_amounts_days_and_grouping(tmp_path):
    day = [date(2026, 5, 1)]
    log = traffic.TrafficLog(tmp_path, lambda: day[0])
    log.add(snap(BRAVE))
    log.name("1.1.1.1", "one.example")
    day[0] = date(2026, 5, 2)
    log.add(snap(BRAVE, Flow("curl", "TCP", "2.2.2.2", 80, 0.0, 5000.0)))
    log.add(None)
    log.save()
    again = traffic.TrafficLog(tmp_path, lambda: day[0])                # after a restart
    today = dict(again.report(1, "ip"))
    assert (today["1.1.1.1"].down, today["1.1.1.1"].up) == (10_000, 1000) and today["2.2.2.2"].up == 50_000
    both = again.report(0, "site")
    assert both[0][0] == "2.2.2.2" and both[1][0] == "one.example" and both[1][1].total == 22_000   # name from day 1
    assert again.report(7, "app")[0][0] == "curl" and len(again.report(2, "ip")) == 2
    where = dict(again.report(0, "country", lambda ip: "AU" if ip == "1.1.1.1" else ""))
    assert where["AU"].total == 22_000 and again.since().day == 1
    text = traffic.to_csv(both).splitlines()
    assert text[2] == "one.example,1.1.1.1,brave,,20000,2000,22000"
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(tmp_path / "traffic/2026-05-02.json").st_mode) == 0o600
    again.clear()
    assert again.report(0) == [] and not list((tmp_path / "traffic").iterdir())


def test_udp_gets_its_own_line_and_headers_do_not(tmp_path):
    log = traffic.TrafficLog(tmp_path)
    log.add(snap(BRAVE, unseen={"down": 50, "up": 30}))                 # only packet headers
    assert [k for k, _ in log.report()] == ["1.1.1.1"]
    quic = Flow("brave", "UDP", "8.8.8.8", 443, None, None)
    log.add(snap(BRAVE, quic, unseen={"down": 1e6, "up": 1000}))
    rows = dict(log.report(1, "ip"))
    assert 9.9e6 < rows[traffic.OTHER].down < 1e7 and list(rows[traffic.OTHER].apps) == ["brave"] and "8.8.8.8" not in rows


def test_old_files_go_and_a_busy_day_stays_small(tmp_path, monkeypatch):
    folder = tmp_path / "traffic"
    folder.mkdir()
    for i in range(1, 29):
        (folder / f"2025-02-{i:02}.json").write_text("{broken")
    monkeypatch.setattr(traffic, "KEEP_DAYS", 10)
    monkeypatch.setattr(traffic, "MOST", 5)
    log = traffic.TrafficLog(tmp_path)
    log.add(snap(*(Flow("p2p", "TCP", f"7.7.7.{i}", 443, 100.0 * i, 0.0) for i in range(1, 21))))
    log.save()
    rows = dict(log.report(1, "ip"))
    assert len(rows) == 6 and rows[traffic.REST].down == 1000 * sum(range(1, 16)) and rows["7.7.7.20"].down == 20_000
    assert len(list(folder.glob("*.json"))) == 10 and log.report(0)        # broken files are skipped


def test_counts_whole_connections(monkeypatch):
    """Bytes sent before the first look at a new connection count too."""
    now = [0.0]
    c = conns.Connections(clock=lambda: now[0])
    line = 'ESTAB 0 0 10.0.0.2:5{n} 9.9.9.9:443 users:(("x",pid=1,fd=3)) cubic bytes_acked:{u} bytes_received:{d}\n'
    c._linux("", "", None)
    now[0] = 10
    s = c._linux(line.format(n=1, u=500, d=70_000), "", None)
    assert s.seconds == 10 and s.flows[0].down * s.seconds == 70_000 and s.flows[0].up * s.seconds == 500
