import http.client
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sysnet import i18n, net, speed, store


class Server(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rate = 1_000_000      # bytes per second and connection
    status = 200

    def log_message(self, *a):
        pass

    def do_GET(self):
        n = int(self.path.split("=")[1])
        self.send_response(self.status)
        self.send_header("Content-Length", str(n if self.status == 200 else 0))
        self.end_headers()
        if self.status != 200:
            return
        start, sent = time.monotonic(), 0
        try:
            while sent < n:
                self.wfile.write(b"x" * 10_000)
                sent += 10_000
                time.sleep(max(0, sent / self.rate - (time.monotonic() - start)))
        except OSError:
            self.close_connection = True

    def do_POST(self):
        n = int(self.headers["Content-Length"])
        start, got = time.monotonic(), 0
        while got < n:
            data = self.rfile.read(min(10_000, n - got))
            if not data:
                return
            got += len(data)
            time.sleep(max(0, got / self.rate - (time.monotonic() - start)))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def connect():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def make():
        c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
        c.connect()
        return c
    yield make
    srv.shutdown()


def test_download_speed(connect):
    seen = []
    got = speed.measure("down", threading.Event(), seen.append, seconds=3, warmup=1, connect=connect)
    assert got == pytest.approx(speed.STREAMS * 8, rel=0.2)      # 1 MB/s each = 8 Mbps each
    assert len(seen) > 5


def test_upload_does_not_count_the_send_buffer(connect, monkeypatch):
    monkeypatch.setattr(Server, "rate", 2_000_000)
    got = speed.measure("up", threading.Event(), seconds=7, warmup=3, connect=connect)
    assert got == pytest.approx(speed.STREAMS * 16, rel=0.35)


def test_rate_limit_offline_and_cancel(connect, monkeypatch):
    monkeypatch.setattr(Server, "status", 429)
    with pytest.raises(net.RateLimited):
        speed.measure("down", threading.Event(), seconds=3, connect=connect)

    def refused():
        raise ConnectionRefusedError
    with pytest.raises(speed.Failed):
        speed.measure("down", threading.Event(), seconds=9, connect=refused)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(speed.Cancelled):
        speed.measure("down", cancel, connect=connect)


def test_result_and_missing_ping():
    r = speed.run_test(threading.Event(), ping=lambda: None, measure=lambda kind, c, p: {"down": 93.44, "up": 9}[kind])
    assert r == {"down": 93.4, "up": 9, "ping": None, "loaded": None}


def test_speed_log(tmp_path):
    log = store.SpeedLog(tmp_path)
    assert log.average() == (0, 0, 0)
    for d in (100, 200):
        log.record({"down": d, "up": 10, "ping": 5, "loaded": None}, "X", None, datetime(2026, 12, 27))
    assert store.SpeedLog(tmp_path).average() == (2, 150, 10)
    log.clear()
    assert store.SpeedLog(tmp_path).data == []


def test_every_text_has_every_language():
    for key, values in i18n.TEXTS.items():
        assert len(values) == len(i18n.LANGUAGES) and all(values), key
    for key in ("ip_cols", "speed_cols", "average"):
        assert len({(v.count("|"), v.count("{n}")) for v in i18n.TEXTS[key]}) == 1
    t = i18n.Texts("xx")
    assert t.lang == "en" and t.percent(7) == "7%"
