"""Small line icons drawn with QPainter (no icon font or image files needed)."""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap

S = 24.0                                    # drawing grid; scaled to the pixmap size


def _house(p):
    path = QPainterPath()
    path.moveTo(4, 11); path.lineTo(12, 4); path.lineTo(20, 11)
    p.drawPath(path)
    p.drawRoundedRect(QRectF(6.5, 10, 11, 9.5), 1.5, 1.5)
    p.drawLine(QPointF(12, 19.5), QPointF(12, 15))


def _folder(p):
    path = QPainterPath()
    path.moveTo(3.5, 7); path.lineTo(9, 7); path.lineTo(11, 9); path.lineTo(20.5, 9); path.lineTo(20.5, 18.5)
    path.lineTo(3.5, 18.5); path.closeSubpath()
    p.drawPath(path)


def _box(p):
    p.drawRoundedRect(QRectF(4, 8, 16, 11), 1.5, 1.5)
    p.drawRect(QRectF(3, 5, 18, 3))
    p.drawLine(QPointF(10, 12), QPointF(14, 12))


def _clock(p):
    p.drawEllipse(QRectF(4, 4, 16, 16))
    p.drawLine(QPointF(12, 12), QPointF(12, 7.5))
    p.drawLine(QPointF(12, 12), QPointF(15.5, 14))


def _flag(p):
    p.drawLine(QPointF(6, 3.5), QPointF(6, 20.5))
    path = QPainterPath()
    path.moveTo(6, 5); path.lineTo(18, 5); path.lineTo(15, 9); path.lineTo(18, 13); path.lineTo(6, 13)
    p.drawPath(path)


def _search(p):
    p.drawEllipse(QRectF(4, 4, 11, 11))
    p.drawLine(QPointF(13.5, 13.5), QPointF(20, 20))


def _doc(p):
    path = QPainterPath()
    path.moveTo(6, 3.5); path.lineTo(14, 3.5); path.lineTo(18.5, 8); path.lineTo(18.5, 20.5); path.lineTo(6, 20.5); path.closeSubpath()
    p.drawPath(path)
    for y in (11, 14, 17):
        p.drawLine(QPointF(9, y), QPointF(15.5, y))


def _report(p):
    p.drawRoundedRect(QRectF(5, 3.5, 14, 17), 1.5, 1.5)
    p.drawLine(QPointF(8.5, 16), QPointF(8.5, 13))
    p.drawLine(QPointF(12, 16), QPointF(12, 9))
    p.drawLine(QPointF(15.5, 16), QPointF(15.5, 11))


def _disk(p):
    p.drawEllipse(QRectF(5, 3.5, 14, 5))
    p.drawLine(QPointF(5, 6), QPointF(5, 18)); p.drawLine(QPointF(19, 6), QPointF(19, 18))
    p.drawArc(QRectF(5, 15.5, 14, 5), 180 * 16, 180 * 16)
    p.drawArc(QRectF(5, 9.5, 14, 5), 180 * 16, 180 * 16)


def _chip(p):
    p.drawRoundedRect(QRectF(6.5, 6.5, 11, 11), 1.5, 1.5)
    p.drawRect(QRectF(10, 10, 4, 4))
    for t in (9.5, 12, 14.5):
        p.drawLine(QPointF(t, 3.5), QPointF(t, 6.5)); p.drawLine(QPointF(t, 17.5), QPointF(t, 20.5))
        p.drawLine(QPointF(3.5, t), QPointF(6.5, t)); p.drawLine(QPointF(17.5, t), QPointF(20.5, t))


def _bug(p):
    p.drawRoundedRect(QRectF(8, 8, 8, 12), 4, 4)
    p.drawEllipse(QRectF(9.5, 4, 5, 4.5))
    for y in (11, 14.5, 18):
        p.drawLine(QPointF(8, y), QPointF(4.5, y - 1.5)); p.drawLine(QPointF(16, y), QPointF(19.5, y - 1.5))
    p.drawLine(QPointF(12, 10), QPointF(12, 19))


def _network(p):
    pts = [QPointF(12, 5), QPointF(5, 18), QPointF(19, 18)]
    for a, b in ((0, 1), (0, 2), (1, 2)):
        p.drawLine(pts[a], pts[b])
    for c in pts:
        p.drawEllipse(c, 2.4, 2.4)


def _image(p):
    p.drawRoundedRect(QRectF(3.5, 5, 17, 14), 2, 2)
    path = QPainterPath()
    path.moveTo(4, 17); path.lineTo(9.5, 11); path.lineTo(13, 14.5); path.lineTo(15.5, 12); path.lineTo(20, 16.5)
    p.drawPath(path)
    p.drawEllipse(QPointF(15.5, 8.8), 1.4, 1.4)


def _windows(p):
    for x, y in ((4, 4), (12.8, 4), (4, 12.8), (12.8, 12.8)):
        p.drawRect(QRectF(x, y, 7.2, 7.2))


def _terminal(p):
    p.drawRoundedRect(QRectF(3, 4.5, 18, 15), 2, 2)
    path = QPainterPath()
    path.moveTo(7, 9); path.lineTo(10.5, 12); path.lineTo(7, 15)
    p.drawPath(path)
    p.drawLine(QPointF(12.5, 15), QPointF(17, 15))


def _globe(p):
    p.drawEllipse(QRectF(4, 4, 16, 16))
    p.drawEllipse(QRectF(8.5, 4, 7, 16))
    p.drawLine(QPointF(4, 12), QPointF(20, 12))


def _phone(p):
    p.drawRoundedRect(QRectF(7, 3.5, 10, 17), 2.2, 2.2)
    p.drawLine(QPointF(10.5, 17.5), QPointF(13.5, 17.5))


def _shield(p):
    path = QPainterPath()
    path.moveTo(12, 3.5); path.lineTo(19, 6.5); path.lineTo(19, 11.5)
    path.cubicTo(19, 16, 15.5, 19, 12, 20.5); path.cubicTo(8.5, 19, 5, 16, 5, 11.5); path.lineTo(5, 6.5); path.closeSubpath()
    p.drawPath(path)
    path = QPainterPath()
    path.moveTo(9, 12); path.lineTo(11.2, 14.2); path.lineTo(15.2, 9.8)
    p.drawPath(path)


def _hex(p):
    path = QPainterPath()
    import math
    for i in range(6):
        a = math.radians(60 * i - 30)
        pt = QPointF(12 + 8.5 * math.cos(a), 12 + 8.5 * math.sin(a))
        path.moveTo(pt) if i == 0 else path.lineTo(pt)
    path.closeSubpath()
    p.drawPath(path)
    f = QFont(p.font())
    f.setPixelSize(7)
    f.setBold(True)
    p.setFont(f)
    p.drawText(QRectF(4, 4, 16, 16), Qt.AlignCenter, "0x")


def _code(p):
    for path_pts in (((9, 7), (4, 12), (9, 17)), ((15, 7), (20, 12), (15, 17))):
        path = QPainterPath()
        path.moveTo(*path_pts[0])
        for pt in path_pts[1:]:
            path.lineTo(*pt)
        p.drawPath(path)
    p.drawLine(QPointF(13.5, 5.5), QPointF(10.5, 18.5))


def _play(p):
    p.drawEllipse(QRectF(3.5, 3.5, 17, 17))
    path = QPainterPath()
    path.moveTo(10, 8); path.lineTo(16, 12); path.lineTo(10, 16); path.closeSubpath()
    p.drawPath(path)


def _step(p):
    p.drawEllipse(QPointF(7, 17), 2.2, 2.2)
    path = QPainterPath()
    path.moveTo(7, 14.5); path.cubicTo(7, 5, 17, 5, 17, 12)
    p.drawPath(path)
    path = QPainterPath()
    path.moveTo(14, 9.5); path.lineTo(17, 12.5); path.lineTo(20, 9.5)
    p.drawPath(path)


def _sliders(p):
    for x, k in ((6, 14), (12, 8), (18, 16)):
        p.drawLine(QPointF(x, 4), QPointF(x, 20))
        p.drawRoundedRect(QRectF(x - 2.2, k - 1.8, 4.4, 3.6), 1.2, 1.2)


def _layers(p):
    for dy in (0, 4.5, 9):
        path = QPainterPath()
        path.moveTo(12, 4 + dy); path.lineTo(20, 8 + dy); path.lineTo(12, 12 + dy); path.lineTo(4, 8 + dy); path.closeSubpath()
        p.drawPath(path)


def _plug(p):
    p.drawRoundedRect(QRectF(6.5, 8, 11, 7), 2, 2)
    p.drawLine(QPointF(9.5, 4), QPointF(9.5, 8)); p.drawLine(QPointF(14.5, 4), QPointF(14.5, 8))
    p.drawLine(QPointF(12, 15), QPointF(12, 20.5))


def _gear(p):
    import math
    path = QPainterPath()
    for i in range(16):
        a = math.radians(i * 22.5)
        r = 8.5 if i % 2 == 0 else 6.8
        pt = QPointF(12 + r * math.cos(a), 12 + r * math.sin(a))
        path.moveTo(pt) if i == 0 else path.lineTo(pt)
    path.closeSubpath()
    p.drawPath(path)
    p.drawEllipse(QPointF(12, 12), 2.8, 2.8)


def _list(p):
    for y in (6.5, 12, 17.5):
        p.drawEllipse(QPointF(5.5, y), 1.1, 1.1)
        p.drawLine(QPointF(9, y), QPointF(20, y))


def _menu(p):
    for y in (7, 12, 17):
        p.drawLine(QPointF(4.5, y), QPointF(19.5, y))


def _diamond(p):
    path = QPainterPath()
    path.moveTo(12, 3); path.lineTo(21, 12); path.lineTo(12, 21); path.lineTo(3, 12); path.closeSubpath()
    p.drawPath(path)
    path = QPainterPath()
    path.moveTo(12, 8); path.lineTo(16, 12); path.lineTo(12, 16); path.lineTo(8, 12); path.closeSubpath()
    p.drawPath(path)


def _popout(p):
    path = QPainterPath()
    path.moveTo(10, 5); path.lineTo(5, 5); path.lineTo(5, 19); path.lineTo(19, 19); path.lineTo(19, 14)
    p.drawPath(path)
    p.drawLine(QPointF(12, 12), QPointF(19.5, 4.5))
    path = QPainterPath()
    path.moveTo(14, 4.5); path.lineTo(19.5, 4.5); path.lineTo(19.5, 10)
    p.drawPath(path)


def _dock(p):
    p.drawRoundedRect(QRectF(4, 4, 16, 16), 2, 2)
    p.drawLine(QPointF(9.5, 4), QPointF(9.5, 20))
    path = QPainterPath()
    path.moveTo(16.5, 9); path.lineTo(13, 12); path.lineTo(16.5, 15)
    p.drawPath(path)


DRAW = {
    "Dashboard": _house, "Investigations": _folder, "Evidence": _box, "Timeline": _clock, "IOC manager": _flag, "Search": _search,
    "Reports": _report, "File system": _doc, "Disk": _disk, "Memory": _chip, "Malware": _bug, "Network": _network, "Images": _image,
    "Documents": _doc, "Windows": _windows, "Linux": _terminal, "Browser": _globe, "Mobile": _phone, "Threat intel": _shield,
    "Hex viewer": _hex, "Disassembler": _code, "Dynamic analysis": _play, "Debugger": _step, "Memory editor": _sliders,
    "Batch processing": _layers, "Plugin manager": _plug, "Settings": _gear, "Activity log": _list, "menu": _menu, "logo": _diamond,
    "popout": _popout, "dock": _dock,
}


def pixmap(name: str, color: str, size: int = 20, width: float = 1.7) -> QPixmap:
    ratio = 2.0                                       # crisp on HiDPI screens
    pm = QPixmap(int(size * ratio), int(size * ratio))
    pm.setDevicePixelRatio(ratio)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(size / S, size / S)
    pen = QPen(QColor(color), width, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    DRAW.get(name, _diamond)(p)
    p.end()
    return pm


def icon(name: str, color: str, active: str | None = None, size: int = 20) -> QIcon:
    ic = QIcon()
    ic.addPixmap(pixmap(name, color, size), QIcon.Normal)
    if active:
        ic.addPixmap(pixmap(name, active, size), QIcon.Selected)
        ic.addPixmap(pixmap(name, active, size), QIcon.Active)
    return ic
