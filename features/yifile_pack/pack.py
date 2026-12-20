from __future__ import annotations

from typing import TYPE_CHECKING

from loguru import logger

from app.i18n import N
from app.models.pack import FeaturePack, TaskParser
from app.models.task import Task, TaskOptions, toSafeFilename
from http_pack.pack import buildEditCards, buildOptionCards, buildStep
from http_pack.task import HttpTaskStep
from .config import yifileConfig
from .extract import ExtractResult, parseShareUrl
from .task import YifileDecryptStep, YifileLinkStep, YifileTask

if TYPE_CHECKING:
    from PySide6.QtWidgets import QWidget
    from app.view.cards.task_cards import TaskCard
    from app.view.components.option_cards import OptionCard


class YifileParser(TaskParser):
    # 先于通用 http 直链（100）：yifile 分享链接须先提取直链再下载
    priority = 90

    def match(self, options: TaskOptions) -> bool:
        return yifileConfig.isEnabled.value and parseShareUrl(options.url) is not None

    async def parse(self, options: TaskOptions) -> Task:
        if options.isProbed:
            return self._buildTask(options, options.file)
        # 分享链接只做格式校验（parseShareUrl 已在 match 通过），立即建任务返回；
        # 直链（分享页/验证码/探测）由链接步骤在任务运行时后台解析，添加任务不等待
        key, _password = parseShareUrl(options.url)
        return self._buildUnresolvedTask(options, key)

    def _buildUnresolvedTask(self, options: TaskOptions, key: str) -> YifileTask:
        task = YifileTask(
            name=f"yifile_{key}",
            url=options.url,
            fileSize=0,
            outputFolder=options.outputFolder,
        )
        task.addStep(YifileLinkStep(stepIndex=1))
        # 下载步暂不持有直链：链接步骤解析后回填 url/文件名/大小/Range 能力
        task.addStep(buildStep(HttpTaskStep, 2, "", options, None))
        return task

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
