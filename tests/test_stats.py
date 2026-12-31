from datetime import datetime, timedelta

from sysnet import stats

NOW = datetime(2026, 5, 10, 20, 0)


def entry(hours_ago, down, vpn=False, **more):
    return {"time": (NOW - timedelta(hours=hours_ago)).isoformat(), "down": down, "up": 10.0,
            "ping": 20, "loaded": None, "isp": "X", "vpn": vpn, **more}


def test_select_and_groups():
    es = [entry(200, 10), entry(30, 50, True), entry(12, 80), entry(1, 100)]
    assert len(stats.select(es, 7, now=NOW)) == 3 and len(stats.select(es, now=NOW)) == 4
    assert len(stats.select(es, vpn=True, now=NOW)) == 1
    g = dict(stats.groups(es))
    assert g["all_tests"]["n"] == 4 and g["all_tests"]["down"] == 60 and g["vpn_on"]["down"] == 50
    assert g["all_tests"]["low"] == 10 and g["all_tests"]["high"] == 100 and g["all_tests"]["loaded"] is None
    assert g["evening"]["down"] == 100 and sum(g[k]["n"] for k in g if k in
                                               ("night", "morning", "afternoon", "evening")) == 4
    assert stats.groups([]) == [] and "vpn_on" not in dict(stats.groups(es[2:]))


def test_slow_tests():
    es = [entry(i, 90) for i in range(8)] + [entry(9, 20), entry(10, 30, True)]
    assert stats.slow_count(es) == 1                # the VPN test has nothing to compare with
    assert stats.slow_count(es, 100) == 2
    assert stats.slow_count([]) == 0


def test_csv():
    lines = stats.to_csv([entry(1, 95.5, True, isp='=1+1,"x"', auto=True)]).splitlines()
    assert len(lines) == 2 and lines[0].startswith("time,download_mbps")
    assert lines[1] == '2026-05-10T19:00:00,95.5,10.0,20,,,"\'=1+1,""x""",1,1'
