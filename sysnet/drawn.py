"""Boxes, bars and small charts that look like a terminal monitor"""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPen
from PySide6.QtWidgets import QWidget

from . import app as A
from .reports import EMPTY, FRAME, load_color


class Drawn(QWidget):
    def _box(self, p, r: QRectF, title: str, right: str = "", tint: QColor | None = None):
        p.setBrush(QColor("#10141c"))
        p.setPen(QPen(FRAME, 1))
        p.drawRoundedRect(r, 6, 6)
        p.setFont(A.ui_font(12, True, True))
        fm = p.fontMetrics()
        for text, left in ((title, True), (right, False)):
            if text:
                w = fm.horizontalAdvance(text)
                x = r.left() + 14 if left else r.right() - 14 - w
                p.fillRect(QRectF(x - 5, r.top() - 2, w + 10, 4), QColor("#161b26"))
                p.fillRect(QRectF(x - 5, r.top() + 0.5, w + 10, 3), QColor("#10141c"))
                self._text(p, x, r.top() - 8, w + 2, text, A.TEXT if left or not tint else tint, True)

    @staticmethod
    def _text(p, x, y, w, text, color, bold=False, right=False, size=11):
        p.setFont(A.ui_font(size, bold, True))
        p.setPen(color)
        text = p.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, int(w) + 1)
        p.drawText(QRectF(x, y, w, 16), Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignRight if right else Qt.AlignmentFlag.AlignLeft), text)

    @staticmethod
    def _blocks(p, x, y, w, percent, color=load_color, h=9.0):
        """■■■■□□□□"""
        n = max(1, int(w // 8))
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            on = percent > 0 and i < max(1, round(n * percent / 100))
            p.setBrush(color(100 * (i + 1) / n) if on else EMPTY)
            p.drawRoundedRect(QRectF(x + i * 8, y, 6, h), 1, 1)

    @staticmethod
    def _spark(p, x, y, w, h, values, low, high, color):
        """Newest on the right, a dot line where nothing happens"""
        n = int(w // 4)
        shown = list(values)[-n:]
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            j = i - (n - len(shown))
            v = shown[j] if j >= 0 else None
            tall = 2.0 if v is None else max(2.0, h * min(1.0, max(0.0, (v - low) / (high - low))))
            p.setBrush(EMPTY if v is None else color(v))
            p.drawRect(QRectF(x + i * 4, y + h - tall, 3, tall))
