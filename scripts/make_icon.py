"""Draws the app icon: the path of untrusted data, from an open ring to a filled dot."""

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QPointF, QRectF, Qt                    # noqa: E402
from PySide6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPainterPath, QPen  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
app = QGuiApplication(sys.argv)
image = QImage(1024, 1024, QImage.Format.Format_ARGB32)
image.fill(Qt.GlobalColor.transparent)
p = QPainter(image)
p.setRenderHint(QPainter.RenderHint.Antialiasing)
p.setPen(Qt.PenStyle.NoPen)
p.setBrush(QColor("#0f5c66"))
p.drawRoundedRect(QRectF(64, 64, 896, 896), 190, 190)
dye, light = QColor("#ff5fb2"), QColor("#ffffff")
path = QPainterPath(QPointF(330, 372))
path.cubicTo(QPointF(330, 640), QPointF(694, 420), QPointF(694, 690))
p.setBrush(Qt.BrushStyle.NoBrush)
p.setPen(QPen(dye, 74, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
p.drawPath(path)
p.setPen(QPen(light, 62))
p.setBrush(QColor("#0f5c66"))
p.drawEllipse(QPointF(330, 318), 84, 84)
p.setPen(Qt.PenStyle.NoPen)
p.setBrush(dye)
p.drawEllipse(QPointF(694, 706), 118, 118)
p.end()
image.scaled(256, 256, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation).save(
    str(ROOT / "vulnwise" / "gui" / "icon.png"))
image.save(str(ROOT / "packaging" / "icon.png"))

from PIL import Image                                               # noqa: E402

big = Image.open(ROOT / "packaging" / "icon.png")
big.save(ROOT / "packaging" / "icon.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])
big.save(ROOT / "packaging" / "icon.icns")
print("Icons written")
