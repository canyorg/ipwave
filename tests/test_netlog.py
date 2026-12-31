import json
import os
import sys
import time

import pytest

from sysnet import netlog

EXT = "abcdefghijklmnopabcdefghijklmnop"
KINDS = ["URL_REQUEST_START_JOB", "SOCKET_BYTES_RECEIVED", "SOCKET_BYTES_SENT", "QUIC_SESSION", "QUIC_SESSION_PACKET_RECEIVED",
         "QUIC_SESSION_PACKET_SENT", "SOCKET_POOL_CONNECT_JOB_CREATED", "CONNECT_JOB_SET_SOCKET", "TCP_CONNECT", "HTTP2_SESSION",
         "HTTP2_SESSION_INITIALIZED", "SSL_SOCKET_BYTES_RECEIVED"]


def write(path, *events, polled=None, end=True, mode="w"):
    """In the layout that Chromium 159 writes: one event per line"""
    constants = {"logEventTypes": {k: i for i, k in enumerate(KINDS)}, "netError": {"ERR_CERT_DATE_INVALID": -201},
                 "timeTickOffset": 1_790_000_000_000, "clientInfo": {"name": "Brave", "version": "1"}}
    lines = [json.dumps({"type": KINDS.index(k), "source": {"id": s, "type": 1}, "phase": 1, "time": str(1000 * i), "params": p})
             for i, (k, s, p) in enumerate(events)]
    text = '{"constants":' + json.dumps(constants) + ',\n"events": [\n' + ",\n".join(lines)
    text += ('],\n"polledData": ' + json.dumps(polled or [{}]) + "\n}\n") if end else ',\n{"type":1,"sou'
    path.write_text(text)
    return path


def request(source, url, page="https://news.example https://news.example", **more):
    return "URL_REQUEST_START_JOB", source, {"url": url, "network_isolation_key": page, "initiator": "x", **more}


EVENTS = [
    request(1, "https://chat.example/secret/path?token=SECRET"),
    ("SOCKET_POOL_CONNECT_JOB_CREATED", 2, {"group_id": "pm/https://chat.example <https://news.example cross_site>"}),
    ("CONNECT_JOB_SET_SOCKET", 2, {"source_dependency": {"id": 3, "type": 10}}),
    ("TCP_CONNECT", 3, {"remote_address": "104.18.32.47:443", "local_address": "10.0.0.2:1"}),
    ("SOCKET_BYTES_RECEIVED", 3, {"byte_count": 5000}), ("SSL_SOCKET_BYTES_RECEIVED", 3, {"byte_count": 4000}),
    ("SOCKET_BYTES_SENT", 3, {"byte_count": 700}),
    request(4, "https://www.video.example/v", "https://video.example https://video.example"),
    ("QUIC_SESSION", 5, {"host": "www.video.example", "port": 443}),
    ("QUIC_SESSION_PACKET_RECEIVED", 5, {"peer_address": "[2a00::5]:443", "size": 1200}),
    ("QUIC_SESSION_PACKET_RECEIVED", 5, {"peer_address": "[2a00::5]:443", "size": 1300}),
    ("QUIC_SESSION_PACKET_SENT", 5, {"size": 90}),
    request(6, "http://collect.example/x", "null", initiator=f"chrome-extension://{EXT}"),
    ("URL_REQUEST_START_JOB", 6, {"net_error": -201}),
    ("HTTP2_SESSION", 7, {"host": "h2.example:443"}), ("HTTP2_SESSION_INITIALIZED", 7, {"source_dependency": {"id": 8}}),
    ("SOCKET_BYTES_SENT", 8, {"byte_count": 11}), ("TCP_CONNECT", 8, {"remote_address": "9.9.9.9:443"}),
    request(9, "http://localhost:3000/"), request(10, "http://127.0.0.1/"), request(11, "chrome://settings"),
]


def test_names_amounts_and_no_page_addresses(tmp_path):
    s = netlog.parse(write(tmp_path / "a.json", *EVENTS, polled=[
        {"hostResolverInfo": {"dns_config": {"secure_dns_mode": 2, "doh_config": {"servers": ["x"]}}}},
        {"extensionInfo": [{"id": EXT, "name": "Coupon Helper"}]}]))
    assert set(s["hosts"]) == {"chat.example", "www.video.example", "collect.example", "h2.example"} and s["requests"] == 3
    chat, video, collect = s["hosts"]["chat.example"], s["hosts"]["www.video.example"], s["hosts"]["collect.example"]
    assert (chat["down"], chat["up"], chat["ips"], chat["pages"]) == (5000, 700, ["104.18.32.47"], ["news.example"])
    assert video["quic"] and (video["down"], video["up"]) == (2500, 90) and video["ips"] == ["2a00::5"] and not video["pages"]
    assert collect["plain"] and collect["errors"] == {"ERR_CERT_DATE_INVALID": 1} and collect["extensions"] == [EXT]
    assert s["extensions"] == {EXT: "Coupon Helper"} and s["secure_dns_in_use"] and s["secure_dns"] == "secure"
    assert s["hosts"]["h2.example"]["ips"] == ["9.9.9.9"] and "SECRET" not in json.dumps(s) and "path" not in json.dumps(s)


def test_unfinished_and_reformatted_files(tmp_path):
    cut = write(tmp_path / "b.json", *EVENTS, end=False)
    assert "chat.example" in netlog.parse(cut)["hosts"] and not netlog.finished(cut)
    good = write(tmp_path / "c.json", *EVENTS)
    assert netlog.finished(good)
    pretty = tmp_path / "d.json"
    pretty.write_text(json.dumps(json.loads(good.read_text()), indent=2))
    assert netlog.parse(pretty)["hosts"] == netlog.parse(good)["hosts"]
    for text in ("", "hello", '{"a": 1}', "[1, 2]", '{"constants": 5}', '{"constants": {}, "events": []}'):
        pretty.write_text(text)
        with pytest.raises(netlog.NotALog):
            netlog.parse(pretty)


def test_export_is_found_when_complete(tmp_path):
    assert netlog.exported(tmp_path) is None
    write(tmp_path / "chrome-net-export-log.json", *EVENTS)
    newer = write(tmp_path / "chrome-net-export-log (1).json", *EVENTS, end=False)
    os.utime(newer, (time.time() + 5,) * 2)
    assert netlog.exported(tmp_path) is None                      # the newest one is still being written
    write(newer, *EVENTS)
    os.utime(newer, (time.time() + 5,) * 2)
    assert netlog.exported(tmp_path) == newer and netlog.exported(tmp_path, time.time() + 60) is None


def test_extension_names(tmp_path, monkeypatch):
    monkeypatch.setattr(netlog.Path, "home", lambda: tmp_path)
    folder = tmp_path / f".config/BraveSoftware/Brave-Browser/Default/Extensions/{EXT}/1.0_0"
    (folder / "_locales/en").mkdir(parents=True)
    (folder / "manifest.json").write_text('{"name": "__MSG_appName__", "default_locale": "en"}')
    (folder / "_locales/en/messages.json").write_text('{"appname": {"message": "Password Keeper"}}')
    assert netlog.extension_name(EXT) == "Password Keeper" and netlog.extension_name("p" * 32) == ""


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")
def test_start_options(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(netlog.subprocess, "Popen", lambda cmd, **k: started.append((cmd, k)))
    monkeypatch.setattr(netlog.shutil, "which", lambda c: "/usr/bin/brave-browser" if c == "brave-browser" else None)
    assert [b.name for b in netlog.installed()] == ["Brave"]
    path = netlog.record(netlog.BROWSERS[0], tmp_path, 180)
    cmd, options = started[0]
    assert cmd[0] == "/usr/bin/brave-browser" and f"--log-net-log={path}" in cmd and "--net-log-duration=180" in cmd
    assert "--restore-last-session" in cmd and options["start_new_session"] and path.parent == tmp_path / "netlog"
