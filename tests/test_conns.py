import time

from sysnet.sites import SiteMap
from sysnet import conns, i18n

TCP = ('ESTAB 0 0 10.100.0.2:4000 142.250.185.78:443 users:(("firefox",pid=9,fd=5)) cubic bytes_acked:{a} bytes_received:{b} segs\n'
       'ESTAB 0 0 10.100.0.2:4001 142.250.185.78:443 users:(("firefox",pid=9,fd=6)) cubic bytes_received:{b}\n'
       'ESTAB 0 0 10.100.0.2:4002 140.82.121.4:22 users:(("ssh",pid=8,fd=5)) cubic bytes_acked:{c} bytes_received:10\n'
       'ESTAB 0 0 192.168.0.114%wlp0s20f3:5000 187.40.49.199:443 cubic bytes_acked:{t} bytes_received:{t}\n'
       'ESTAB 0 0 192.168.0.114:5001 192.168.0.1:80 users:(("curl",pid=7,fd=5)) cubic bytes_received:{t}\n'
       'ESTAB 0 0 127.0.0.1:1 127.0.0.1:2 users:(("db",pid=6,fd=5)) cubic bytes_acked:{t} bytes_received:{t}\n')
UDP = 'ESTAB 0 0 10.100.0.2:6000 [::ffff:142.250.1.1]:443 users:(("chrome",pid=5,fd=5))\n'


def two(outside="192.168.0.114"):
    now = [0.0]
    c = conns.Connections(clock=lambda: now[0])
    assert c._linux(TCP.format(a=0, b=0, c=0, t=0), "", outside) is None      # only a baseline
    now[0] = 2.0
    return c._linux(TCP.format(a=100, b=4000, c=9000, t=900_000), UDP, outside)


def test_flows_with_vpn():
    s = two()
    assert s.tunnel == "187.40.49.199:443"
    assert [(f.app, f.address, f.down, f.up) for f in s.flows] == [
        ("ssh", "140.82.121.4:22", 0, 4500), ("firefox", "142.250.185.78:443", 4000, 50),
        ("chrome", "142.250.1.1:443", None, None)]
    assert s.busiest("down").app == "firefox" and s.busiest("up").service == "SSH"
    assert s.top_app() == ("ssh", "rate", 4500)
    assert [f.service for f in s.udp()] == ["QUIC"]


def test_without_vpn_nothing_is_hidden():
    s = two(outside=None)
    assert s.tunnel == "" and {f.app for f in s.flows} == {"", "ssh", "firefox", "curl", "chrome"}


def test_closed_socket_keeps_its_app():
    now = [0.0]
    c = conns.Connections(clock=lambda: now[0])
    line = "{} 0 0 10.0.0.5:4000 1.2.3.4:443 {}cubic bytes_acked:{} bytes_received:0\n"
    c._linux(line.format("ESTAB", 'users:(("sysnet",pid=9,fd=5)) ', 1000), "", None)
    for n in (3000, 5000):
        now[0] += 2
        assert c._linux(line.format("FIN-WAIT-1", "", n), "", None).top_app() == ("sysnet", "rate", 1000)


def test_addresses():
    assert conns.split_address("[2a00:1450::1]:443") == ("2a00:1450::1", 443)
    assert conns.split_address("[fe80::1%wlan0]:53") == ("fe80::1", 53)
    assert conns.split_address("*:*") == ("", 0)
    assert conns.Flow("x", "TCP", "2a00::1", 443).address == "[2a00::1]:443"


def test_names():
    table = {"142.250.185.78": "fra16s51-in-f14.1e100.net", "93.184.215.14": "www.example.co.uk",
             "140.82.121.4": "lb-140-82-121-4-fra.github.com"}

    def resolve(ip):
        if ip not in table:
            raise OSError
        return table[ip]
    n = conns.Names(resolve, owner=lambda ip, servers: "", sites=SiteMap(names=[]))
    assert n.site("104.18.2.3") == n.site("2606:4700::1") == "Cloudflare"
    assert n.site("192.168.0.1") == "LAN"
    for ip in (*table, "8.8.8.8"):
        n.site(ip)
    time.sleep(0.3)
    assert [n.site(ip) for ip in (*table, "8.8.8.8")] == ["Google", "example.co.uk", "GitHub", ""]
    assert n.looked_up("8.8.8.8") and not n.looked_up("142.250.185.78")
    assert n.host("142.250.185.78").endswith("1e100.net")


def test_columns_match():
    assert {v.count("|") for v in i18n.TEXTS["flow_cols"]} == {10}


def test_live():
    c = conns.Connections()
    c.sample()
    time.sleep(0.05)
    c.sample()
    assert isinstance(conns.Connections._psutil(None), conns.Snapshot)


def test_traffic_in_no_connection():
    now = [0.0]
    c = conns.Connections(clock=lambda: now[0])
    c._linux(TCP.format(a=0, b=0, c=0, t=0), "", None, ("tun0", 0, 0))
    now[0] = 2.0
    s = c._linux(TCP.format(a=0, b=1000, c=0, t=0), "", None, ("tun0", 1_002_000, 500))
    assert s.unseen == {"down": 500_000, "up": 250}
    now[0] = 4.0
    assert c._linux(TCP.format(a=0, b=1000, c=0, t=0), "", None, ("wlan0", 9e9, 9e9)).unseen == {}
