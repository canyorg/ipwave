import os

from sysnet import risk
from sysnet.conns import Names
from sysnet.probe import owner_from_asn
from sysnet.sites import POPULAR, SiteMap

IPSUM = "# IPsum\n5.6.7.8\t10\n1.2.3.4\t1\n9.9.9.9\t3\n999.1.1.1\t4\nnonsense\n"
DROP4 = '{"cidr":"45.9.0.0/16","sblid":"x"}\n{"cidr":"45.10.4.0/22"}\n{"type":"metadata","records":2}\n'
DROP6 = '{"cidr":"2001:678:254::/48","sblid":"x"}\n'


C2 = "#ip,ioc\n45.77.1.2,Possible Cobaltstrike C2 IP\n10.0.0.1,Possible\nrubbish\n"


def answers(host, path):
    return C2 if "C2Intel" in path else IPSUM if "ipsum" in path else DROP6 if "v6" in path else DROP4


def test_score():
    import tempfile
    lists = risk.Lists(tempfile.mkdtemp(), get=answers)
    assert lists.score("1.2.3.4", 443) == (None, [])                  # no lists yet: no opinion
    lists.refresh(wait=True)
    assert lists.score("8.8.8.8", 443) == (1, [])
    assert lists.score("8.8.8.8", 4444, known=False) == (3, [("r_owner", 0), ("r_port", 4444)])
    assert lists.score("8.8.8.8", 80)[0] == 2
    assert [lists.score(ip, 443)[0] for ip in ("1.2.3.4", "9.9.9.9", "5.6.7.8")] == [4, 7, 10]
    assert lists.score("5.6.7.8", 443)[1] == [("r_lists", 10)]
    assert [lists.score(ip, 443)[0] for ip in ("45.8.255.255", "45.9.0.0", "45.9.255.255", "45.10.0.1", "45.10.7.255",
                                               "2001:678:254::1", "2001:678:255::1")] == [1, 10, 10, 1, 10, 10, 1]
    assert lists.score("192.168.1.1", 443)[0] is None and lists.score("198.18.2.14", 443)[0] is None


def test_lists_are_kept_and_renewed_once_a_day(tmp_path):
    calls, now, good = [], [1e9], [True]

    def get(host, path):
        calls.append(path)
        if not good[0]:
            return "<html>error page</html>"
        return answers(host, path)
    a = risk.Lists(tmp_path, get=get, clock=lambda: now[0])
    a.refresh(wait=True)
    a.refresh(wait=True)
    assert len(calls) == 4
    b = risk.Lists(tmp_path, get=get, clock=lambda: now[0] + 3600)
    b.refresh(wait=True)
    assert len(calls) == 4 and b.score("5.6.7.8", 443)[0] == 10        # from the disk
    good[0], now[0] = False, 1e9 + 90000
    a.refresh(wait=True)
    assert len(calls) == 8 and a.score("5.6.7.8", 443)[0] == 10        # rubbish does not replace a list
    assert sorted(os.listdir(tmp_path / "lists")) == ["c2.txt", "drop4.txt", "drop6.txt", "ipsum.txt"]


def test_colors_go_from_green_to_red():
    shades = [risk.color(v) for v in range(1, 11)]
    assert shades[0] == "#4ade80" and shades[4] == "#facc15" and shades[9] == "#ef4444" and len(set(shades)) == 10


def test_websites_behind_an_address():
    table = {"www.a.com": ["104.16.0.1"], "a.com": ["104.16.0.1", "104.16.0.2"], "api.b.com": ["104.16.0.1"],
             "blocked.com": ["0.0.0.0", "::", "127.0.0.1"], "virtual.com": ["198.18.2.14"], "g.com": ["8.8.8.8"]}
    now = [0.0]
    m = SiteMap(list(table), lambda n: table[n], lambda: now[0])
    m.refresh(wait=True)
    assert m.find("104.16.0.1") == ["a.com", "api.b.com"] and m.find("0.0.0.0") == [] and m.find("9.9.9.9") == []
    names = Names(lambda ip: "dns.google.com" if ip == "8.8.8.8" else "", lambda ip, s: "Microsoft Corporation", m)
    assert names.site("104.16.0.2") == "a.com" and names.site("104.16.0.9") == "Cloudflare"
    assert names.site("198.18.2.14") == "virtual.com" and names.site("198.18.0.5") == "VPN/proxy"
    names.site("8.8.8.8"), names.site("20.190.159.128")
    import time
    time.sleep(0.3)
    assert names.site("8.8.8.8") == "Google"                          # a clear owner is not replaced by a guess
    assert names.site("20.190.159.128") == "Microsoft"
    table.clear()
    now[0] = 1e6
    m.expire()
    broken = SiteMap(["x"], lambda n: [], lambda: 0)
    broken.refresh(wait=True)
    assert broken.find("1.1.1.1") == []
    assert len(POPULAR) == len(set(POPULAR)) and all("." in n and n == n.lower() for n in POPULAR)


def test_owner_from_the_routing_registry():
    for text, want in (("8075 | US | arin | 1997-03-31 | MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation, US", "Microsoft"),
                       ("16509 | US | arin | 2000-05-04 | AMAZON-02 - Amazon.com, Inc., US", "Amazon.com"),
                       ("24940 | DE | ripencc | 2002-06-03 | HETZNER-AS, DE", "HETZNER-AS"), ("", "")):
        assert owner_from_asn(text) == want
