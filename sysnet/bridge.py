"""restic speaks to this little server on the own computer, and it hands everything on to Proton's program.

restic keeps its backup in many small encrypted files and wants to list, read, write and delete them. Proton's program
can do that, one file at a time. In between stands restic's own simple protocol (https://restic.readthedocs.io, "REST
backend"). Only 127.0.0.1, a port and a password that are new each time, and nothing readable passes through: restic
has encrypted it before.
"""
from __future__ import annotations

import base64
import hmac
import json
import os
import re
import secrets
import shutil
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

KINDS = ("data", "keys", "locks", "snapshots", "index")
NAME = re.compile(r"[0-9a-f]{64}")
CACHE = 1 << 30                                                    # fetched files that wait for the next question


class Bridge:
    """far: an object with listed(folder) -> {name: size}, make(folder), put(path, folder), get(folder, name, target) and drop(folder, name)"""

    def __init__(self, far, trouble=Exception):
        self.far, self.error, self._kind, self._lists, self._lock = far, None, trouble, {}, threading.RLock()
        self.busy = threading.Semaphore(2)                         # not too many programs at once
        self.tmp = Path(tempfile.mkdtemp(prefix="sysnet-bridge-"))
        self.user, self.password = "sysnet", secrets.token_hex(24)
        want = "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version, timeout = "HTTP/1.1", 600

            def log_message(self, *args):
                pass

            def answer(self, code, body=b"", kind="application/octet-stream", size=None, extra=()):
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body) if size is None else size))
                for k, v in extra:
                    self.send_header(k, v)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def work(self):
                length = self.headers.get("Content-Length") or "0"
                length = int(length) if length.isdigit() else 0
                if not hmac.compare_digest(self.headers.get("Authorization") or "", want):
                    self.close_connection = True
                    return self.answer(401)
                path, _, query = self.path.partition("?")
                parts = [x for x in path.split("/") if x]
                try:
                    if not parts and self.command == "POST" and "create=true" in query:
                        return self.answer(200)
                    if parts == ["config"]:
                        return self.file("", "config", length)
                    if len(parts) == 1 and parts[0] in KINDS and self.command == "GET":
                        rows = [{"name": n, "size": s} for n, s in bridge.names(parts[0]).items() if NAME.fullmatch(n)]
                        return self.answer(200, json.dumps(rows).encode(), "application/vnd.x.restic.rest.v2")
                    if len(parts) == 2 and parts[0] in KINDS and NAME.fullmatch(parts[1]):
                        return self.file(parts[0], parts[1], length)
                    self.close_connection = True
                    return self.answer(404)
                except (ConnectionError, TimeoutError):
                    self.close_connection = True
                except Exception as e:                             # said once by the one who asked restic
                    bridge.error = bridge.error or e
                    self.close_connection = True
                    self.answer(500)

            do_GET = do_HEAD = do_POST = do_DELETE = work

            def file(self, kind, name, length):
                if self.command == "POST":
                    place = Path(tempfile.mkdtemp(dir=bridge.tmp))
                    try:
                        with open(place / name, "xb") as f:
                            while length > 0 and (part := self.rfile.read(min(length, 1 << 20))):
                                f.write(part)
                                length -= len(part)
                        if length:
                            raise ConnectionError("cut off")
                        bridge.store(kind, place / name)
                    finally:
                        shutil.rmtree(place, ignore_errors=True)
                    return self.answer(200)
                size = bridge.names(kind).get(name)
                if size is None:
                    return self.answer(404)
                if self.command == "DELETE":
                    bridge.remove(kind, name)
                    return self.answer(200)
                if self.command == "HEAD":
                    return self.answer(200, size=size)
                with bridge.fetched(kind, name) as f:
                    size = os.fstat(f.fileno()).st_size
                    m = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers.get("Range") or "")
                    first = int(m[1]) if m else 0
                    last = min(int(m[2]), size - 1) if m and m[2] else size - 1
                    if first > last and size:
                        return self.answer(416)
                    self.answer(206 if m else 200, size=last - first + 1 if size else 0, extra=[("Content-Range", f"bytes {first}-{last}/{size}")] if m else ())
                    f.seek(first)
                    left = last - first + 1
                    while left > 0 and (part := f.read(min(left, 1 << 20))):
                        self.wfile.write(part)
                        left -= len(part)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def address(self) -> str:
        return f"rest:http://{self.user}:{self.password}@127.0.0.1:{self.server.server_address[1]}/"

    def names(self, kind: str) -> dict[str, int]:
        with self._lock:                                           # asked once; afterwards we know what we changed ourselves
            if kind not in self._lists:
                self._lists[kind] = self.far.listed(kind)
            return dict(self._lists[kind])

    def store(self, kind: str, path: Path):
        size, known = path.stat().st_size, self.names(kind)
        if known.get(path.name) == size and kind:                  # the name is the checksum of the content
            return
        with self._lock:
            self.far.make(kind)
        with self.busy:
            self.far.put(path, kind)
        with self._lock:
            self._lists[kind][path.name] = size

    def remove(self, kind: str, name: str):
        with self.busy:
            self.far.drop(kind, name)
        with self._lock:
            self._lists[kind].pop(name, None)
            (self.tmp / f"{kind}-{name}").unlink(missing_ok=True)

    def fetched(self, kind: str, name: str):
        """The file, opened. The last ones stay for a while, because restic reads them piece by piece."""
        there = self.tmp / f"{kind}-{name}"
        with self._lock:
            if not there.exists():
                place = Path(tempfile.mkdtemp(dir=self.tmp))
                try:
                    self.far.get(kind, name, place)
                    kept = sorted((p for p in self.tmp.iterdir() if p.is_file()), key=lambda p: p.stat().st_mtime)
                    while kept and sum(p.stat().st_size for p in kept) > CACHE:
                        kept.pop(0).unlink(missing_ok=True)
                    os.replace(place / name, there)
                finally:
                    shutil.rmtree(place, ignore_errors=True)
            os.utime(there)
            return open(there, "rb")

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)
