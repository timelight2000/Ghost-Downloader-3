from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from loguru import logger

from app.i18n import N
from app.models.pack import FeaturePack, TaskParser
from app.models.task import Task, TaskError, TaskOptions, toSafeFilename
from http_pack.pack import buildEditCards, buildOptionCards, buildStep, probe
from http_pack.task import HttpTaskStep
from .config import yifileConfig
from .extract import ExtractError, ExtractResult, extract, parseShareUrl
from .task import YifileDecryptStep, YifileTask

if TYPE_CHECKING:
    from PySide6.QtWidgets import QWidget
    from app.view.cards.task_cards import TaskCard
    from app.view.components.option_cards import OptionCard

EXTRACT_ERROR_MESSAGES = {
    "invalid": N("TaskErrors", "分享链接无效或已失效"),
    "cookie": N("TaskErrors", "YiFile Cookie 未配置或已失效：请在浏览器打开分享页，从请求头复制 Cookie 粘贴到设置"),
    "network": N("TaskErrors", "分享页获取失败：{detail}"),
    "aborted": N("TaskErrors", "{detail}"),
    "captcha": N("TaskErrors", "{detail}"),
    "other": N("TaskErrors", "{detail}"),
}


def toExtractTaskError(error: ExtractError) -> TaskError:
    message = EXTRACT_ERROR_MESSAGES.get(error.reason, N("TaskErrors", "{detail}"))
    return TaskError(message, detail=error.msg)


class YifileParser(TaskParser):
    # 先于通用 http 直链（100）：yifile 分享链接须先提取直链再下载
    priority = 90

    def match(self, options: TaskOptions) -> bool:
        return yifileConfig.isEnabled.value and parseShareUrl(options.url) is not None

    async def parse(self, options: TaskOptions) -> Task:
        from .captcha_dialog import askCaptcha

        if options.isProbed:
            return self._buildTask(options, options.file)
        try:
            result = await extract(options.url, yifileConfig.cookie.value, askCaptcha)
        except ExtractError as e:
            raise toExtractTaskError(e) from e
        # 身份预设（raw + 朴素 UA）已由 toPresetOptions 按 *yifile.com 注入，直链同域直接沿用
        file = await probe(replace(options, url=result.dl3))
        return self._buildTask(options, file, result)

    def _buildTask(self, options: TaskOptions, file, result: ExtractResult | None) -> YifileTask:
        key, password = parseShareUrl(options.url)
        if result is None:
            # 上游已完成探测（直链即分享链接本身的场景）：有密码视为加密
            result = ExtractResult(dl3=options.url, name=file.name, size=file.fileSize,
                                   encrypted=bool(password), password=password)
        name = toSafeFilename(result.name, fallback=file.name)
        task = YifileTask(
            name=name,
            url=options.url,
            fileSize=file.fileSize,
            outputFolder=options.outputFolder,
        )
        task.addStep(buildStep(HttpTaskStep, 1, result.dl3, options, file))
        if result.encrypted:
            if password:
                task.addStep(YifileDecryptStep(stepIndex=2, password=password))
            else:
                logger.warning("分享标记为加密但链接未携带密码，按未加密下载: {}", result.dl3)
        return task


class YifilePack(FeaturePack):
    packId = "yifile"
    capturedLinks = N("YifilePack", "YiFile 分享链接")
    config = yifileConfig
    parsers = [YifileParser]

    def taskCardClass(self, task: Task) -> type[TaskCard] | None:
        from http_pack.cards import HttpTaskCard
        return HttpTaskCard

    def optionCards(self, task: Task, parent: QWidget | None = None) -> list[OptionCard]:
        return buildOptionCards(task, parent)

    def editCards(self, task: Task, parent: QWidget | None = None) -> list[OptionCard]:
        return buildEditCards(task, parent)
