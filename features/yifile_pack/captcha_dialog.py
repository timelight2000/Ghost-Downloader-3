from __future__ import annotations

import threading

from PySide6.QtCore import Qt
from PySide6.QtGui import QImage, QPixmap
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QLineEdit, QVBoxLayout

from qfluentwidgets import PushButton, PrimaryPushButton


class CaptchaDialog(QDialog):
    """验证码输入对话框：展示验证码图片，返回用户输入的文字。"""

    def __init__(self, png: bytes, parent=None):
        super().__init__(parent)
        self.setWindowTitle(self.tr("YiFile 验证码"))
        self.setFixedSize(280, 0)

        image = QImage()
        image.loadFromData(png)
        self.imageLabel = QLabel(self)
        self.imageLabel.setPixmap(QPixmap.fromImage(image).scaledToWidth(180, Qt.TransformationMode.SmoothTransformation))
        self.imageLabel.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.input = QLineEdit(self)
        self.input.setPlaceholderText(self.tr("请输入图片中的字符"))
        self.input.setMaxLength(8)

        self.okButton = PrimaryPushButton(self.tr("确定"), self)
        self.cancelButton = PushButton(self.tr("放弃"), self)
        self.okButton.setEnabled(False)
        self.input.textChanged.connect(lambda text: self.okButton.setEnabled(bool(text.strip())))
        self.okButton.clicked.connect(self.accept)
        self.cancelButton.clicked.connect(self.reject)

        buttonLayout = QHBoxLayout()
        buttonLayout.addStretch(1)
        buttonLayout.addWidget(self.okButton)
        buttonLayout.addWidget(self.cancelButton)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)
        layout.addWidget(self.imageLabel)
        layout.addWidget(self.input)
        layout.addLayout(buttonLayout)

        self.input.setFocus()

    def code(self) -> str:
        return self.input.text().strip()


def askCaptcha(png: bytes) -> str | None:
    """供 extract() 使用：在 GUI 线程弹出对话框等待用户输入；无图形界面时返回 None（放弃）。

    调用者是 asyncio worker 线程。Qt 对象的线程亲和性由**创建它的线程**决定，
    在工作线程创建 QObject/对话框会导致信号变 DirectConnection、跨线程 show() 挂起，
    因此整个对话框流程必须投递到 GUI 线程执行：用
    QTimer.singleShot(msec, context, functor) 投递到 signalBus（GUI 线程归属），
    worker 在此用 threading.Event 阻塞等待结果。
    """
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    from app.platform.desktop import raiseWindow
    from app.signal_bus import signalBus

    app = QApplication.instance()
    if app is None:
        return None

    state: dict[str, str | None] = {"code": None}
    done = threading.Event()

    def runOnGui() -> None:
        dialog = CaptchaDialog(png, parent=app.activeWindow())
        try:
            raiseWindow(dialog)
            if dialog.exec() == QDialog.DialogCode.Accepted and dialog.code():
                state["code"] = dialog.code()
        finally:
            dialog.deleteLater()
            done.set()

    QTimer.singleShot(0, signalBus, runOnGui)
    done.wait()
    return state["code"]
