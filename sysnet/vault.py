"""The quarantine: files that can no longer do anything, until the user decides. No Qt.

A file is stored with every byte changed, so that nothing can start it and no other scanner stumbles over it. It can be
put back unchanged. Only files of the user are moved; what belongs to the system stays with the package manager.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path

from .store import _JsonFile, is_number, texts

TWIST = bytes(b ^ 0xA5 for b in range(256))
PIECE = 1 << 20
MOST = 2_000                                       # files
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
BINARY = getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)


class Refused(Exception):
    """key of a text: v_<key>"""


def open_file(path: str) -> int:
    """An ordinary file and no link, or Refused"""
    try:
        fd = os.open(path, os.O_RDONLY | NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | BINARY)
    except FileNotFoundError:
        raise Refused("gone") from None
    except OSError:
        raise Refused("rights") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode) or os.path.islink(path):
        os.close(fd)
        raise Refused("kind")
    return fd


class Vault(_JsonFile):
    def __init__(self, folder: Path, clock=time.time):
        self.room = Path(folder) / "quarantine"
        super().__init__(self.room / "list.json", [])
        self._clock, self._lock = clock, threading.RLock()

    def fits(self, _, e) -> bool:
        return texts(e, "id", "path", "name", "sha256", "why") and bool(re.fullmatch(r"[0-9a-f]{24}", e["id"])) and is_number(e.get("at")) and is_number(e.get("size")) and is_number(e.get("mode"))

    def file(self, id: str) -> Path:
        return self.room / f"{id}.locked"

    def listed(self) -> list[dict]:
        with self._lock:
            return [dict(e) for e in reversed(self.data)]

    def get(self, id: str) -> dict | None:
        return next((e for e in self.listed() if e["id"] == id), None)

    def take(self, path: str, why: str = "", home: str = "", name: str = "") -> dict:
        """Locks the file away. home: where it goes when it is put back, if that is not where it lies now. Raises Refused."""
        fd = open_file(path)
        with os.fdopen(fd, "rb") as f:
            old = os.fstat(f.fileno())
            self.room.mkdir(parents=True, exist_ok=True)
            os.chmod(self.room, 0o700)
            id, h = secrets.token_hex(12), hashlib.sha256()
            target = self.file(id)
            try:
                with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | BINARY, 0o600), "wb") as out:
                    while part := f.read(PIECE):
                        h.update(part)
                        out.write(part.translate(TWIST))
                    out.flush()
                    os.fsync(out.fileno())
            except OSError:
                target.unlink(missing_ok=True)
                raise Refused("space") from None
        try:
            now = os.lstat(path)
            if (now.st_ino, now.st_dev, now.st_size) != (old.st_ino, old.st_dev, old.st_size):
                raise Refused("changed")
            if os.name == "nt":
                os.chmod(path, stat.S_IWRITE)
            os.unlink(path)
        except OSError:
            target.unlink(missing_ok=True)
            raise Refused("rights") from None
        except Refused:
            target.unlink(missing_ok=True)
            raise
        e = {"id": id, "path": home or os.path.abspath(path), "name": name or os.path.basename(home or path), "sha256": h.hexdigest(), "why": why[:400], "at": round(self._clock(), 1),
             "size": old.st_size, "mode": stat.S_IMODE(old.st_mode)}
        with self._lock:
            self.data.append(e)
            self.save()
        return dict(e)

    def unlock(self, e: dict, target: str):
        """Writes the original contents to a new file that did not exist. Raises Refused."""
        h = hashlib.sha256()
        fd = open_file(str(self.file(e["id"])))
        with os.fdopen(fd, "rb") as f:
            try:
                out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | BINARY, 0o600)
            except FileExistsError:
                raise
            except OSError:
                raise Refused("rights") from None
            try:
                with os.fdopen(out, "wb") as o:
                    while part := f.read(PIECE):
                        part = part.translate(TWIST)
                        h.update(part)
                        o.write(part)
            except OSError:
                os.unlink(target)
                raise Refused("space") from None
        if h.hexdigest() != e["sha256"]:                # damaged or swapped in the meantime
            os.unlink(target)
            raise Refused("damaged")

    def restore(self, id: str) -> str:
        """Puts the file back where it was, never over another one and never executable. Returns its new path."""
        if not (e := self.get(id)):
            raise Refused("gone")
        home = Path(e["path"])
        try:
            home.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            raise Refused("rights") from None
        for n in range(100):
            target = home if not n else home.with_name(f"{home.stem} ({n}){home.suffix}")
            try:
                self.unlock(e, str(target))
                break
            except FileExistsError:
                continue
        else:
            raise Refused("rights")
        if os.name != "nt":
            os.chmod(target, e["mode"] & 0o666 | 0o600)
        self.delete(id)
        return str(target)

    def delete(self, id: str):
        with self._lock:
            if e := self.get(id):
                self.file(id).unlink(missing_ok=True)
                self.data = [x for x in self.data if x["id"] != e["id"]]
                self.save()

    def old(self, days: int) -> int:
        """Deletes what has lain here for that long. Returns how many."""
        gone = [e["id"] for e in self.listed() if days and self._clock() - e["at"] > days * 86400]
        for id in gone:
            self.delete(id)
        return len(gone)
