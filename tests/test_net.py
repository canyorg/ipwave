import json
import sys
from types import SimpleNamespace

import pytest

from sysnet import net

MULLVAD = """Global
         Protocols: LLMNR=resolve -mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub

Link 2 (wlp0s20f3)
    Current Scopes: DNS LLMNR/IPv4
         Protocols: +DefaultRoute LLMNR=resolve -mDNS
Current DNS Server: 192.168.178.1
       DNS Servers: 192.168.178.1 fd00::1
        DNS Domain: fritz.box

Link 5 (wg0-mullvad)
    Current Scopes: DNS
         Protocols: +DefaultRoute LLMNR=resolve
       DNS Servers: 10.64.0.1
        DNS Domain: ~.
"""


def test_vpn_dns_wins():
    assert net.parse_resolvectl(MULLVAD) == ["10.64.0.1"]


def test_plain_dns_current_first_and_multiline():
    text = MULLVAD.split("Link 5")[0].replace(
        "192.168.178.1 fd00::1", "192.168.178.1\n                    fd00::1")
    assert net.parse_resolvectl(text) == ["192.168.178.1", "fd00::1"]


def test_split_dns_link_is_ignored():
    text = "Link 3 (tun0)\n  Protocols: -DefaultRoute\n  DNS Servers: 10.8.0.1\n  DNS Domain: ~corp\n"
    assert net.parse_resolvectl(text) == []


def test_global_dns_over_tls_name():
    text = "Global\n  Protocols: +DNSOverTLS\n  DNS Servers: 1.1.1.1:853#cloudflare-dns.com [2606:4700:4700::1111]:853#x\n"
    assert net.parse_resolvectl(text) == ["1.1.1.1", "2606:4700:4700::1111"]


def test_dns_label():
    assert net.dns_label(["9.9.9.9", "1.1.1.1"]) == "9.9.9.9 (Quad9) +1"
    assert net.dns_label(["192.168.1.1"]) == "192.168.1.1 (router)"
    assert net.dns_label(["84.200.69.80"]) == "84.200.69.80"
    assert net.dns_label(["103.86.96.100", "103.86.99.100"]) == "103.86.96.100 (NordVPN) +1"
    assert net.dns_label([]) == ""


def test_public_ip_falls_back_and_rejects_html():
    def get(host, path, ipv4):
        if host == "api.ipify.org":
            raise OSError
        return "<html>login</html>" if host == "checkip.amazonaws.com" else "203.0.113.7\n"
    assert net.public_ip(get) == "203.0.113.7"
    assert net.public_ip(lambda *a: "<html>captive portal</html>") is None


def test_geo_cache_fallback_and_rate_limit():
    calls = []

    def get(host, path, ipv4):
        calls.append(host)
        if host == "ipwho.is":
            raise net.RateLimited(host)
        return json.dumps({"country": "DE", "city": "Frankfurt am Main", "org": "AS39351 31173 Services AB"})
    geo = net.GeoLookup(get, clock=lambda: 0)
    assert geo("203.0.113.7") == net.Geo("DE", "Frankfurt am Main", "31173 Services AB")
    geo("203.0.113.7")
    geo("203.0.113.8")
    assert calls == ["ipwho.is", "ipinfo.io", "ipinfo.io"]


def test_ipwhois_format():
    d = {"success": True, "country_code": "DE", "city": "Munich",
         "connection": {"isp": "M-net", "org": "x"}}
    assert net._parse_ipwhois(d) == net.Geo("DE", "Munich", "M-net")
    with pytest.raises(ValueError):
        net._parse_ipwhois({"success": False})


def test_traffic_rate_and_adapter_switch(monkeypatch):
    now = [0.0]
    c = {"wifi": SimpleNamespace(bytes_recv=0, bytes_sent=0),
         "vpn": SimpleNamespace(bytes_recv=10**9, bytes_sent=10**9)}
    monkeypatch.setattr(net.psutil, "net_io_counters", lambda pernic: c)
    t = net.Traffic(clock=lambda: now[0])
    assert t.sample("wifi") == (0, 0)
    now[0], c["wifi"].bytes_recv, c["wifi"].bytes_sent = 0.5, 1000, 500
    assert t.sample("wifi") == (2000, 1000)
    assert t.delta == (1000, 500)
    now[0] = 1.0
    assert t.sample("vpn") == (0, 0)     # no fake spike when the VPN comes up
    assert t.sample(None) == (0, 0)


def test_human_rate():
    assert [net.human_rate(x) for x in (0, 999, 1500, 250_000, 999_600, 12_340_000)] == \
        ["0 B/s", "999 B/s", "1.5 KB/s", "250 KB/s", "1.0 MB/s", "12.3 MB/s"]


def test_windows_registry_dns(monkeypatch):
    if sys.platform == "win32":
        assert isinstance(net.dns_servers(net.local_ip()), list)
        return
    regs = {"a": {"DhcpIPAddress": "192.168.1.5", "NameServer": "", "DhcpNameServer": "192.168.1.1 8.8.8.8"},
            "b": {"IPAddress": ["10.66.1.2"], "NameServer": "10.64.0.1", "DhcpNameServer": "1.1.1.1"}}

    class Key:
        def __init__(self, d): self.d = d
        def __enter__(self): return self
        def __exit__(self, *a): pass

    def query(k, n):
        if n not in k.d:
            raise OSError
        return k.d[n], 1
    monkeypatch.setitem(sys.modules, "winreg", SimpleNamespace(
        HKEY_LOCAL_MACHINE=0, QueryValueEx=query, QueryInfoKey=lambda k: (len(k.d),),
        EnumKey=lambda k, i: list(k.d)[i],
        OpenKey=lambda k, n: Key(regs if k == 0 else regs[n])))
    assert net._windows_adapter("192.168.1.5")[1] == ["192.168.1.1", "8.8.8.8"]
    assert net._windows_adapter("10.66.1.2") == ("b", ["10.64.0.1"])


def test_live_calls_do_not_raise():
    ip = net.local_ip()
    net.active_nic(ip)
    assert isinstance(net.dns_servers(ip), list)
    assert net.os_label()


def test_short_city():
    assert net.short_city("Frankfurt am Main (Innenstadt I)") == "Frankfurt"
    assert net.short_city("New York") == "New York"
    assert net.short_city("Amsterdam") == "Amsterdam"
