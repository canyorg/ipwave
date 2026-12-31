from sysnet import advice, i18n, probe


def e(down, up=30, vpn=False, **k):
    return {"down": down, "up": up, "ping": 15, "loaded": 40, "vpn": vpn, **k}


def test_normal_day_has_no_problem():
    r = advice.assess(e(80), [e(90), e(95), e(88)])
    assert r.problems == [] and r.tips == [] and r.usual_down == 95


def test_slow_compared_with_usual_and_with_contract():
    assert advice.assess(e(40), [e(90), e(95), e(88)]).problems == ["p_down"]
    assert advice.assess(e(40), []).problems == []             # nothing to compare with yet
    assert advice.assess(e(40), [], expected=100).problems == ["p_down"]
    assert advice.assess(e(4), [e(4.1)] * 5, expected=6).problems == []     # a slow contract is no fault


def test_vpn_and_bad_days_do_not_distort_the_usual_speed():
    past = [e(95)] * 4 + [e(20, vpn=True)] * 4
    assert advice.assess(e(19, vpn=True), past).problems == []
    assert advice.usual([e(2), e(3), e(90), e(92), e(95)], "down") == 92


def test_the_case_this_was_made_for():
    link = {"kind": "wifi", "ghz": 2.4, "signal": "-55 dBm", "weak": False, "powersave": True}
    r = advice.assess(e(2.3, up=3.6, vpn=True, ping=198, loaded=754, link=link), [])
    r2 = advice.assess({**e(2.3), "ping": 198, "loaded": 754, "link": link, "vpn": True}, [])
    assert r2.problems == ["p_down", "p_ping", "p_bloat"]
    assert r2.tips[:3] == ["t_powersave", "t_usb", "t_band"] and "t_vpn" in r2.tips
    assert "p_down" in r.problems


def test_cable_tips():
    r = advice.assess(e(90, link={"kind": "cable", "mbps": 100}), [e(900)] * 3)
    assert r.tips[0] == "t_port" and "t_cable" not in r.tips and r.tips[-1] == "t_provider"


def test_every_key_has_a_text():
    import re
    from pathlib import Path
    src = Path(advice.__file__).read_text()
    for key in re.findall(r'"([pt]_[a-z]+)"', src):
        assert key in i18n.TEXTS


def test_link_parsers():
    iw = "Connected to aa (on wlp0)\n\tSSID: TP\n\tfreq: 2437.0\n\tsignal: -74 dBm\n"
    assert probe.parse_iw(iw, "Power save: on\n") == \
        {"ghz": 2.4, "signal": "-74 dBm", "weak": True, "powersave": True}
    assert probe.parse_iw(iw.replace("2437", "5180"), "")["ghz"] == 5
    assert probe.parse_iw("Not connected.\n", "") == {}
    de = "    Band                   : 2,4 GHz\n    Kanal : 6\n    Signal                 : 43%\n"
    assert probe.parse_netsh_link(de) == {"ghz": 2.4, "signal": "43%", "weak": True}
    assert isinstance(probe.link_info(), dict)
