"""Which program is using this file or folder? Only reads. No Qt.

Linux: the open files of every process in /proc. Programs of other users stay invisible without root.
Windows: the Restart Manager, the part that installers ask the same question.
"""
from __future__ import annotations

import ctypes
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from .probe import LINUX, WIN
from .sysinfo import Process

OPEN, WRITES, LOADED, INSIDE, RUNS = "open", "writes", "loaded", "inside", "runs"        # weakest word last in a line of a table
ORDER = (WRITES, OPEN, RUNS, INSIDE, LOADED)
MOST, SHORTEST, SECONDS, AT_ONCE = 500, 3, 15.0, 25


@dataclass
class Holder:
    process: Process
    path: str
    how: set[str] = field(default_factory=set)


@dataclass
class Answer:
    found: list[Holder] = field(default_factory=list)
    hidden: int = 0                    # processes that may not be looked into
    cut: bool = False                  # there is more, or it took too long
    problem: str = ""                  # "short", "missing", "path"


def process(pid: int, me: str) -> Process | None:
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            user = p.username()
            return Process(pid, p.name(), user, start=p.create_time(), parent=p.ppid(), mine=bool(me) and user == me)
    except (psutil.Error, OSError):
        return None


def matcher(text: str):
    """A path means this file, or everything in this folder. Anything else is a part of a name."""
    if text.startswith("/"):
        whole = os.path.realpath(text)
        below = whole.rstrip("/") + "/"
        return lambda path: path == whole or path == text or path.startswith(below)
    word = text.lower()
    return lambda path: word in path.lower()


def used_by(base: Path, fits) -> dict[str, set[str]]:
    """{path: how} for one folder of /proc"""
    out: dict[str, set[str]] = {}

    def add(path: str, how: str):
        if path.startswith("/") and not path.startswith(("/dev/null", "/memfd:", "/dev/shm/")) and fits(path.removesuffix(" (deleted)")):
            out.setdefault(path, set()).add(how)
    fds = os.listdir(base / "fd")                   # PermissionError: somebody else's process
    for fd in fds:
        link = base / "fd" / fd
        try:
            add(os.readlink(link), WRITES if os.lstat(link).st_mode & 0o200 else OPEN)
        except OSError:
            continue
    for name, how in (("cwd", INSIDE), ("exe", RUNS)):
        try:
            add(os.readlink(base / name), how)
        except OSError:
            pass
    try:
        with open(base / "maps", errors="replace") as f:
            for line in f:
                i = line.find("/", 40)
                if i > 0:
                    add(line[i:].rstrip("\n"), LOADED)
    except OSError:
        pass
    return out


def find_linux(text: str, me: str, proc=Path("/proc"), clock=time.monotonic) -> Answer:
    if text.startswith("~"):
        text = os.path.expanduser(text)
    if not text.startswith("/") and len(text) < SHORTEST:
        return Answer(problem="short")
    if text.startswith("/") and not os.path.lexists(text):
        return Answer(problem="missing")
    out, fits, end = Answer(), matcher(text), clock() + SECONDS
    for pid in sorted(int(n) for n in os.listdir(proc) if n.isdecimal()):
        if clock() > end or len(out.found) >= MOST:
            out.cut = True
            break
        try:
            uses = used_by(proc / str(pid), fits)
        except PermissionError:
            out.hidden += 1
            continue
        except OSError:                               # it has just ended
            continue
        p = process(pid, me) if uses else None
        for path, how in sorted(uses.items()) if p else ():
            out.found.append(Holder(p, path, how - {LOADED} or how))
    return out


# ----------------------------------------------------------------- Windows

class Unique(ctypes.Structure):
    _fields_ = [("pid", ctypes.c_uint32), ("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


class Info(ctypes.Structure):
    _fields_ = [("process", Unique), ("name", ctypes.c_wchar * 256), ("service", ctypes.c_wchar * 64), ("kind", ctypes.c_int),
                ("status", ctypes.c_uint32), ("session", ctypes.c_uint32), ("restartable", ctypes.c_int)]


def holders_of(files: list[str]) -> list[int] | None:
    """Numbers of the processes that use one of these files. None: Windows did not answer, which is not the same as nobody."""
    api, session, key = ctypes.WinDLL("rstrtmgr"), ctypes.c_uint32(), ctypes.create_unicode_buffer(33)
    if api.RmStartSession(ctypes.byref(session), 0, key):
        return None
    try:
        names = (ctypes.c_wchar_p * len(files))(*files)
        if api.RmRegisterResources(session, len(files), names, 0, None, 0, None):
            return None
        needed, count, reasons = ctypes.c_uint32(), ctypes.c_uint32(0), ctypes.c_uint32()
        for _ in range(5):                          # the number can grow between two questions
            room = (Info * max(1, count.value))()
            code = api.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), room, ctypes.byref(reasons))
            if code == 0:
                return [room[i].process.pid for i in range(count.value)]
            if code != 234:                         # not "more data"
                return None
            count.value = needed.value + 5
        return None
    finally:
        api.RmEndSession(session)


def find_windows(text: str, me: str, clock=time.monotonic) -> Answer:
    if not re.match(r"[A-Za-z]:[\\/]|\\\\", text):
        return Answer(problem="path")
    if not os.path.exists(text):
        return Answer(problem="missing")
    files, out, end = [text], Answer(), clock() + SECONDS
    if os.path.isdir(text):
        files = []
        for folder, _, names in os.walk(text):
            files += [os.path.join(folder, n) for n in names]
            if len(files) >= MOST or clock() > end:
                files, out.cut = files[:MOST], True
                break
    seen: dict[int, Process | None] = {}
    for i in range(0, len(files), AT_ONCE):
        some = files[i:i + AT_ONCE]
        if len(some) > 1 and holders_of(some) == []:  # one question for many: usually nobody uses any of them
            continue
        for f in some:                                # somebody does, or one odd file among them spoiled the answer
            if clock() > end:
                out.cut = True
                return out
            for pid in holders_of([f]) or ():
                if pid not in seen:
                    seen[pid] = process(pid, me)
                if seen[pid]:
                    out.found.append(Holder(seen[pid], f, {OPEN}))
    return out


def find(text: str) -> Answer:
    text = text.strip().strip('"')
    try:
        me = psutil.Process().username()
    except psutil.Error:
        me = ""
    if "\0" in text or not text:
        return Answer(problem="short")
    return find_windows(text, me) if WIN else find_linux(text, me) if LINUX else Answer(problem="path")
