"""Text from outside is text, never markup.

Qt draws HTML wherever a text merely looks like it. Names of programs, devices, Wi-Fi networks and
servers come from strangers; as HTML they could load a picture, on Windows even from a stranger's
file server, which would hand over the login. So everything passes through here first.
"""
from __future__ import annotations

import html

from PySide6 import QtWidgets


def plain(text: str) -> str:
    """The same words, for labels and tool tips that guess the format themselves"""
    if "<" not in text:
        return text                       # without a tag Qt takes it as it is
    return f"<p style='white-space:pre-wrap'>{html.escape(text)}</p>"


class QMessageBox(QtWidgets.QMessageBox):
    """The usual message box, but it shows every text literally."""

    def __init__(self, *args):
        super().__init__(*(plain(a) if isinstance(a, str) else a for a in args))

    @staticmethod
    def _shown(kind, args):
        return getattr(QtWidgets.QMessageBox, kind)(*args[:2], plain(args[2]), *args[3:])

    @staticmethod
    def question(*args):
        return QMessageBox._shown("question", args)

    @staticmethod
    def warning(*args):
        return QMessageBox._shown("warning", args)

    @staticmethod
    def information(*args):
        return QMessageBox._shown("information", args)


def popup(menu: QtWidgets.QMenu, pos):
    """Shows a menu and throws it away afterwards; its parent would otherwise keep every one."""
    try:
        menu.exec(pos)
    finally:
        menu.deleteLater()


def retire(window: QtWidgets.QWidget | None):
    """A window that gets a successor. Closing alone only hides it, with everything it holds."""
    if window:
        window.close()
        window.deleteLater()
