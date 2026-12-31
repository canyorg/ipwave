"""Download and upload speed test against Cloudflare's public measurement servers."""
from __future__ import annotations

import http.client
import os
import socket
import ssl
import threading
import time
from statistics import median

from . import net, probe

HOST = "speed.cloudflare.com"
SECONDS, WARMUP = 8.0, 2.0        # the first seconds do not count: TCP is still speeding up
STREAMS = 6
REQUEST = 25_000_000              # bytes per request
LIMIT = {"down": 500_000_000, "up": 250_000_000}   # a very fast line stops early
BLOCK = os.urandom(16_384)        # random, so nothing on the way can compress it


class Failed(Exception):
    pass


class Cancelled(Exception):
    pass


def _connect() -> http.client.HTTPConnection:
    conn = http.client.HTTPSConnection(HOST, timeout=5, context=ssl.create_default_context())
    net.connect(conn)
    return conn


class _Stream(threading.Thread):
    def __init__(self, kind: str, stop: threading.Event, connect):
        super().__init__(daemon=True)
        self.kind, self.stop, self.connect = kind, stop, connect
        self.bytes, self.error = 0, None

    def run(self):
        misses = 0
        while not self.stop.is_set() and misses < 3:
            conn = None
            try:
                conn = self.connect()
                if self.kind == "up":
                    # A big send buffer would count data that has not left yet.
                    conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262_144)
                while not self.stop.is_set():
                    (self._down if self.kind == "down" else self._up)(conn)
                    misses = 0
            except net.RateLimited as e:
                self.error = e
                return
            except (OSError, http.client.HTTPException) as e:
                self.error = e
                misses += 1
                self.stop.wait(0.3)
            finally:
                if conn:
                    conn.close()

    @staticmethod
    def _check(res):
        if res.status == 429:
            raise net.RateLimited(HOST)
        if res.status != 200:
            raise OSError(f"HTTP {res.status}")

    def _down(self, conn):
        conn.request("GET", f"/__down?bytes={REQUEST}", headers=net.UA)
        res = conn.getresponse()
        self._check(res)
        while not self.stop.is_set():
            data = res.read1(65_536)
            if not data:
                return
            self.bytes += len(data)

    def _up(self, conn):
        size = REQUEST // len(BLOCK) * len(BLOCK)
        conn.putrequest("POST", f"/__up?bytes={size}")
        for k, v in {**net.UA, "Content-Type": "application/octet-stream",
                     "Content-Length": str(size)}.items():
            conn.putheader(k, v)
        conn.endheaders()
        for _ in range(size // len(BLOCK)):
            if self.stop.is_set():
                return
            conn.send(BLOCK)
            self.bytes += len(BLOCK)
        res = conn.getresponse()
        res.read()
        self._check(res)


def measure(kind: str, cancel: threading.Event, progress=lambda mbps: None,
            seconds=SECONDS, warmup=WARMUP, connect=_connect) -> float:
    """Megabits per second in one direction."""
    stop = threading.Event()
    streams = [_Stream(kind, stop, connect) for _ in range(STREAMS)]
    start = time.monotonic()
    marks = [(start, 0)]
    try:
        for s in streams:
            s.start()
        while True:
            if cancel.wait(0.25):
                raise Cancelled
            now, total = time.monotonic(), sum(s.bytes for s in streams)
            marks.append((now, total))
            old = marks[max(0, len(marks) - 5)]
            progress((total - old[1]) * 8e-6 / (now - old[0]))
            if now - start >= seconds or total >= LIMIT[kind] or not any(s.is_alive() for s in streams):
                break
    finally:
        stop.set()
    if not marks[-1][1]:
        error = next((s.error for s in streams if s.error), None)
        raise error if isinstance(error, net.RateLimited) else Failed(str(error))
    end = marks[-1]
    # Count from the end of the warm-up; a test that stopped early counts whole.
    base = next((m for m in marks if m[0] - start >= warmup), end)
    if end[0] - base[0] < 1:
        base = marks[0]
    return (end[1] - base[1]) * 8e-6 / (end[0] - base[0])


class _LoadedPing(threading.Thread):
    """Ping while the line is busy. Much slower than idle means bufferbloat."""

    def __init__(self, ping):
        super().__init__(daemon=True)
        self.ping, self.stop, self.results = ping, threading.Event(), []

    def run(self):
        while not self.stop.wait(0.5):
            ms = self.ping()
            if ms is not None:
                self.results.append(ms)


def run_test(cancel: threading.Event, progress=lambda kind, mbps: None,
             ping=probe.ping, measure=measure, link=lambda: {}) -> dict:
    """The whole test, about 17 seconds."""
    facts = link()
    idle = [ms for ms in (ping() for _ in range(5)) if ms is not None]
    loaded = _LoadedPing(ping)
    loaded.start()
    try:
        down = measure("down", cancel, lambda v: progress("down", v))
        up = measure("up", cancel, lambda v: progress("up", v))
    finally:
        loaded.stop.set()
    return {"down": round(down, 1), "up": round(up, 1),
            "ping": round(median(idle), 1) if idle else None,
            "loaded": round(median(loaded.results), 1) if loaded.results else None,
            **({"link": facts} if facts else {})}


def human_mbps(v: float) -> str:
    return f"{v:.0f}" if v >= 99.5 else f"{v:.1f}"
