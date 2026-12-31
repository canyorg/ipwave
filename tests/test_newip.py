"""The command behind the "New" button"""
import shutil
import sys

import pytest

from sysnet import newip


def test_last_line():
    assert newip.last_line("bash: no job control in this shell\n\x1b[32mConnecting\x1b[0m\r-\r\\\rDone!\n\n") == "Done!"
    assert newip.last_line("") == ""


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"), reason="needs bash")
def test_uses_the_users_alias(tmp_path, monkeypatch):
    monkeypatch.setenv("SHELL", shutil.which("bash"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(newip.shutil, "which", lambda tool: None)
    (tmp_path / ".bashrc").write_text("")
    assert newip.change() == (None, "")
    (tmp_path / ".bashrc").write_text("alias newip='echo first; echo moved to de1234'\nalias broken='echo no server; false'\n")
    assert newip.find() == "newip" and newip.change() == (True, "moved to de1234")
    assert newip.change("broken") == (False, "no server")
    assert newip.call("sleep 30", 1)[0] == 124


def test_falls_back_to_the_vpn_program(monkeypatch):
    if sys.platform == "win32":
        return
    monkeypatch.setattr(newip, "call", lambda *a: (1, ""))
    monkeypatch.setattr(newip.shutil, "which", lambda tool: "/usr/bin/nordvpn" if tool == "nordvpn" else None)
    assert newip.find() == "nordvpn connect" and newip.find("mine") == "mine"
