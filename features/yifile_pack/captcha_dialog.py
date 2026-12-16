from __future__ import annotations

from PySide6.QtCore import QEventLoop, QObject, Qt, Signal
from PySide6.QtGui import QImage, QPixmap
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QLineEdit, QVBoxLayout, QWidget

from qfluentwidgets import PushButton, PrimaryPushButton


class CaptchaDialog(QDialog):
    """验证码输入对话框：展示验证码图片，返回用户输入的文字。"""

    def __init__(self, png: bytes, parent: QWidget | None = None):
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


class CaptchaBridge(QObject):
    """从 worker 线程请求 GUI 线程弹出验证码对话框，阻塞等待结果。

    对象以 GUI 线程的 QApplication 为 parent（归属 GUI 线程），
    worker 线程 emit 的信号按 queued 投递到 GUI 线程执行。
    """
    _requested = Signal(bytes)

    def __init__(self, app):
        super().__init__(app)
        self._result: str = ""
        self._accepted = False
        self._loop = QEventLoop()
        self._requested.connect(self._onRequested)

    def ask(self, png: bytes) -> str | None:
        self._result, self._accepted = "", False
        self._requested.emit(png)
        self._loop.exec()
        return self._result if self._accepted else None

    def _onRequested(self, png: bytes) -> None:
        from app.platform.desktop import raiseWindow

        dialog = CaptchaDialog(png, parent=self._qApp().activeWindow())
        try:
            raiseWindow(dialog)
            if dialog.exec() == QDialog.DialogCode.Accepted and dialog.code():
                self._result = dialog.code()
                self._accepted = True
        finally:
            self._loop.quit()
            dialog.deleteLater()


def askCaptcha(png: bytes) -> str | None:
    """供 extract() 使用：弹出 GUI 对话框等待用户输入；无图形界面时返回 None（放弃）。"""
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance()
    if app is None:
        return None
    bridge = CaptchaBridge(app)
    try:
        return bridge.ask(png)
    finally:
        bridge.deleteLater()
