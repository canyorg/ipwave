"""Gets another public address: with the user's own "newip" command, or with the VPN's program. No Qt."""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys

from .probe import NO_WINDOW, WIN, tool_path

TIMEOUT = 90
CLIENTS = (("nordvpn", "nordvpn connect"), ("mullvad", "mullvad reconnect --wait"))
NOISE = re.compile(r"cannot set terminal process group|no job control in this shell|can't access tty")


def shell(command: str) -> list[str]:
    """Aliases and functions only exist in an interactive shell."""
    if WIN:
        return [tool_path("cmd"), "/c", command]
    return [os.environ.get("SHELL") or "/bin/bash", "-i", "-c", command]


def call(command: str, timeout=TIMEOUT) -> tuple[int, str]:
    """(exit code, last line it printed). A session of its own keeps it away from our terminal."""
    try:
        p = subprocess.Popen(shell(command), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace", start_new_session=not WIN, **NO_WINDOW)
    except OSError as e:
        return 127, str(e)
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            p.kill() if WIN else os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        return 124, f"no answer after {timeout} s"
    return p.returncode, last_line(out)


def last_line(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text).replace("\r", "\n")
    lines = [x.strip() for x in text.splitlines() if x.strip(" -\\|/") and not NOISE.search(x)]
    return lines[-1][:200] if lines else ""


def find(own: str = "") -> str:
    """The command to use: the one from the settings, the alias "newip", the VPN's program, or nothing."""
    if own:
        return own
    if not WIN and call("type newip", 20)[0] == 0:
        return "newip"
    return next((command for tool, command in CLIENTS if shutil.which(tool)), "") if sys.platform != "win32" else ""


def change(own: str = "") -> tuple[bool | None, str]:
    """(did it work, what it said); None if there is no command to run"""
    command = find(own)
    if not command:
        return None, ""
    code, said = call(command)
    return code == 0, said
