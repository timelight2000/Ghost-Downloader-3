from __future__ import annotations

import asyncio
import re
from dataclasses import replace
from email.message import Message
from email.utils import collapse_rfc2231_value
from mimetypes import guess_extension
from time import time_ns
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlparse, parse_qs

from loguru import logger

from app.client import buildClient, toEmulation
from app.config.cfg import cfg
from app.i18n import N
from app.models.pack import FeaturePack, TaskParser
from app.models.task import (
    RemoteFile, Task, TaskError, TaskOptions, ResourceTaskOptions, SpecialFileSize,
)
from app.platform.filesystem import toSafeFilename
from .task import HttpTask, HttpTaskStep
from .proxy_pool import ProxyEntry, ProxyPool, getProxyPool, maskProxyUrl

if TYPE_CHECKING:
    from PySide6.QtWidgets import QWidget
    from app.view.cards.task_cards import TaskCard
    from app.view.components.option_cards import OptionCard


DOWNLOADABLE_EXTENSIONS = frozenset({
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".ts", ".m2ts",
    ".mp3", ".flac", ".wav", ".aac", ".ogg", ".m4a", ".wma", ".opus",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".zst",
    ".exe", ".msi", ".dmg", ".deb", ".rpm", ".appimage", ".pkg",
    ".iso", ".img",
    ".pdf", ".epub",
    ".apk", ".ipa",
})


# 池模式探测参数：单次探测整请求超时（秒）；顺延不设上限，扫全池直到成功或穷尽
PROBE_TIMEOUT = 10
# 带 Range 请求收到 200（Range 被忽略）且 content-length 小于此值，判定为 CDN
# "出口 IP 冷却"错误页（如 YiFile 的 592 字节冷却页），不得用作文件大小
TINY_200_MAX = 1024


class _ProbeFailed(Exception):
    """单次探测失败。gotResponse=True 表示收到了 HTTP 响应（服务器行为，非代理故障）。"""

    def __init__(self, cause: BaseException, gotResponse: bool):
        super().__init__(str(cause) or type(cause).__name__)
        self.cause = cause
        self.gotResponse = gotResponse


async def probe(options: TaskOptions) -> RemoteFile:
    pool = getProxyPool()
    if pool is None:
        try:
            return await _probeOnce(options, None, 30)
        except _ProbeFailed as e:
            raise e.cause from e
    return await _probeWithPool(options, pool)


async def _probeWithPool(options: TaskOptions, pool: ProxyPool) -> RemoteFile:
    """池模式探测：重置黑名单后逐个空闲代理顺延，直到解析成功或池耗尽。

    无响应的失败（连接重置/超时）是代理故障 → 标黑；
    收到响应的失败（403/404 等）多为站点按出口 IP 封禁 → 中立归还，继续下一个。
    不设尝试上限，扫全池（大池时最坏耗时可达分钟级）。
    """
    pool.reset_for_new_task()
    tried: set[ProxyEntry] = set()
    total = pool.total_count()
    lastError: _ProbeFailed | None = None
    attempt = 0
    while True:
        entry = pool.try_acquire_next(frozenset(tried))
        if entry is None:
            break
        attempt += 1
        try:
            result = await _probeOnce(options, entry, PROBE_TIMEOUT)
        except _ProbeFailed as e:
            pool.release(entry, None if e.gotResponse else False)
            lastError = e
            tried.add(entry)
            logger.warning(
                "探测代理失败 (第 {}/{} 次), 尝试下一个: {} ({})",
                attempt, total, maskProxyUrl(entry.url),
                "收到响应但结果异常" if e.gotResponse else "代理未响应",
            )
            continue
        except BaseException:
            # 取消等异常：中立归还后原样抛出
            pool.release(entry, None)
            raise
        pool.release(entry, True)  # 探测成功：标 proven，下载优先使用
        logger.info("探测成功: {} (第 {} 次尝试, 共 {} 个代理)", maskProxyUrl(entry.url), attempt, total)
        return result

    if lastError is None:
        raise TaskError(N("TaskErrors", "代理池为空，请检查 proxy.txt"))
    raise TaskError(
        N("TaskErrors", "所有代理解析均失败：{detail}"),
        detail=str(lastError),
    ) from lastError


async def _probeOnce(options: TaskOptions, entry: ProxyEntry | None, timeout: int) -> RemoteFile:
    """单次探测：经指定代理（None 走全局代理设置）取前几字节，解析文件名、大小与 Range 支持。"""
    url = options.url
    userAgent = options.userAgent
    name = ""
    profile = options.clientProfile or cfg.clientProfile.value
    sourceUa = (
        options.sourceUserAgent
        or next((v for k, v in options.headers.items() if k.lower() == "user-agent"), "")
    ) if profile == "auto" and not userAgent else ""
    emulation = toEmulation(profile, sourceUa)
    client = buildClient(
        emulation=emulation,
        headers=options.headers or None,
        userAgent=userAgent or None,
        sourceUserAgent=sourceUa,
        timeout=timeout,
        proxyUrl=entry.url if entry is not None else None,
    )

    def rangeTotal(h: dict) -> int:
        cr = h.get("content-range", "")
        if not cr or "/" not in cr:
            return SpecialFileSize.UNKNOWN
        _, _, total = cr.rpartition("/")
        if not total or total == "*":
            return SpecialFileSize.UNKNOWN
        try:
            size = int(total)
        except ValueError:
            return SpecialFileSize.UNKNOWN
        return size if size > 0 else SpecialFileSize.UNKNOWN

    def bodyLength(h: dict) -> int:
        val = h.get("content-length", "").strip()
        if not val:
            return SpecialFileSize.UNKNOWN
        try:
            length = int(val)
        except ValueError:
            return SpecialFileSize.UNKNOWN
        return length if length > 0 else SpecialFileSize.UNKNOWN

    async def request(rangeValue: str = "") -> tuple[int, dict[str, str], str]:
        probeHeaders = {"accept-encoding": "identity"}
        if rangeValue:
            probeHeaders["range"] = rangeValue
        try:
            response = await client.get(url, headers=probeHeaders)
        except BaseException as e:
            if not isinstance(e, asyncio.CancelledError):
                raise _ProbeFailed(e, gotResponse=False) from e
            raise
        try:
            status = response.status.as_int()
            if status not in {200, 206, 416}:
                response.raise_for_status()
            return (
                status,
                {bytes(k).decode().lower(): bytes(v).decode() for k, v in response.headers},
                str(response.url),
            )
        except BaseException as e:
            if not isinstance(e, asyncio.CancelledError):
                raise _ProbeFailed(e, gotResponse=True) from e
            raise
        finally:
            response.close()

    try:
        statusCode, responseHeaders, finalUrl = await request("bytes=1-1")

        fileSize = rangeTotal(responseHeaders)
        canUseRangeRequests = statusCode == 206 and "content-range" in responseHeaders

        if canUseRangeRequests:
            logger.debug(
                "偏移 Range 探测成功, content-range: {}, fileSize: {}",
                responseHeaders.get("content-range", ""), fileSize,
            )
        else:
            fileSize = bodyLength(responseHeaders)
            logger.debug(
                "偏移 Range 探测返回 {}, content-length: {}",
                statusCode, responseHeaders.get("content-length", ""),
            )

            if statusCode == 200 and fileSize in {SpecialFileSize.UNKNOWN, 1}:
                fbStatus, fbHeaders, _ = await request("bytes=0-0")
                fbSize = rangeTotal(fbHeaders)
                if fbStatus == 206 and "content-range" in fbHeaders:
                    logger.debug(
                        "回退 Range 探测成功, content-range: {}, fileSize: {}",
                        fbHeaders.get("content-range", ""), fbSize,
                    )
                    fileSize = fbSize
                    canUseRangeRequests = True
                else:
                    if fileSize == SpecialFileSize.UNKNOWN:
                        fileSize = bodyLength(fbHeaders)
                        if fileSize == SpecialFileSize.UNKNOWN and fbStatus == 416:
                            fileSize = rangeTotal(fbHeaders)

        cd = responseHeaders.get("content-disposition", "")
        if cd:
            msg = Message()
            msg["Content-Disposition"] = cd
            params = msg.get_params(header="Content-Disposition")
            paramDict = {k.lower(): v for k, v in params}
            name = unquote(collapse_rfc2231_value(
                paramDict.get("filename") or paramDict.get("filename*") or ""
            )).strip("\"' ")

        if not name and "content-location" in responseHeaders:
            cl = responseHeaders["content-location"]
            name = unquote(urlparse(cl).path.split("/")[-1])

        if not name:
            queryParams = parse_qs(urlparse(finalUrl).query)
            rcd = queryParams.get("response-content-disposition", [""])[0]
            if "filename=" in rcd.lower():
                m = re.search(r'filename\s*=\s*["\']?([^"\';]+)["\']?', rcd, re.IGNORECASE)
                if m:
                    name = unquote(m.group(1)).strip("\"' ")

        if not name:
            path = urlparse(finalUrl).path
            if path and "/" in path:
                cleanPath = path.split(";")[0]
                name = unquote(cleanPath.split("/")[-1])

        contentType = responseHeaders.get("content-type", "").split(";", 1)[0].lower().strip()
        standardExt = guess_extension(contentType) if contentType else ""
        standardExt = standardExt or ""

        if not name:
            name = f"file_{time_ns()}{standardExt}"
        elif "." not in name and standardExt:
            name = f"{name}{standardExt}"

        name = toSafeFilename(name, fallback=f"file_{time_ns()}")

        lastModified = responseHeaders.get("last-modified", "")

        # CDN"出口 IP 冷却"错误页：Range 请求被忽略（200）且响应体极小，
        # 其 content-length 不得用作文件大小；放弃当前出口（服务器行为，不标黑代理）
        if statusCode == 200 and not canUseRangeRequests and 0 < fileSize < TINY_200_MAX:
            raise _ProbeFailed(
                Exception(f"收到 {fileSize} 字节的响应（Range 请求被忽略），疑似出口 IP 冷却错误页"),
                gotResponse=True,
            )
    except BaseException as e:
        # 响应已到手后的解析异常同样归类为"收到响应"
        if not isinstance(e, (asyncio.CancelledError, _ProbeFailed)):
            raise _ProbeFailed(e, gotResponse=True) from e
        raise
    finally:
        client.close()

    return RemoteFile(
        name=name,
        fileSize=fileSize,
        canUseRangeRequests=canUseRangeRequests,
        lastModified=lastModified,
        contentType=contentType,
    )


def buildStep(stepType: type[HttpTaskStep], stepIndex: int, url: str, options: TaskOptions,
              file: RemoteFile | None = None, **kwargs) -> HttpTaskStep:
    fields = {
        "stepIndex": stepIndex,
        "url": url,
        "fileSize": file.fileSize if file else 0,
        "headers": dict(options.headers),
        "clientProfile": options.clientProfile,
        "userAgent": options.userAgent,
        "subworkerCount": options.subworkerCount,
        "canUseRangeRequests": file.canUseRangeRequests if file else False,
        "lastModified": file.lastModified if file else "",
    }
    return stepType(**{**fields, **kwargs})


def buildTask(options: TaskOptions) -> HttpTask:
    name = options.file.name
    if isinstance(options, ResourceTaskOptions) and options.name:
        name = toSafeFilename(options.name, fallback=f"file_{time_ns()}")
    task = HttpTask(
        name=name,
        url=options.url,
        fileSize=options.file.fileSize,
        outputFolder=options.outputFolder,
    )
    task.addStep(buildStep(HttpTaskStep, 1, options.url, options, options.file))
    return task


class HttpParser(TaskParser):
    priority = 100

    def match(self, options: TaskOptions) -> bool:
        return urlparse(options.url).scheme.lower() in {"http", "https"}

    def matchPassive(self, options: TaskOptions) -> bool:
        parsed = urlparse(options.url)
        if parsed.scheme.lower() not in {"http", "https"}:
            return False
        path = parsed.path.lower()
        return any(path.endswith(ext) for ext in DOWNLOADABLE_EXTENSIONS)

    async def parse(self, options: TaskOptions) -> Task:
        if options.isProbed:
            return buildTask(options)
        if isinstance(options, ResourceTaskOptions) and options.name and options.size > 0:
            file = RemoteFile(name=options.name, fileSize=options.size, canUseRangeRequests=options.canUseRangeRequests)
            return await self.pack.parse(replace(options, file=file))
        return await self.pack.parse(replace(options, file=await probe(options)))


def buildOptionCards(task: Task, parent: QWidget | None = None) -> list[OptionCard]:
    from app.view.components.option_cards import (
        ClientProfileCard, HeadersEditCard, OutputFolderCard, SubworkerCountCard,
    )
    step = next((s for s in task.steps if isinstance(s, HttpTaskStep)), None)
    if step is None:
        return []
    return [
        OutputFolderCard(parent, initial=task.outputFolder),
        HeadersEditCard(parent, initial=step.headers),
        ClientProfileCard(parent, initial=step.clientProfile, initialUserAgent=step.userAgent),
        SubworkerCountCard(parent, initial=step.subworkerCount),
    ]


def buildEditCards(task: Task, parent: QWidget | None = None) -> list[OptionCard]:
    from app.view.components.option_cards import UrlEditCard
    return [
        UrlEditCard(parent, initial=task.url),
        *buildOptionCards(task, parent),
    ]


class HttpPack(FeaturePack):
    packId = "http"
    capturedLinks = N("HttpPack", "文件直链（视频、音频、压缩包、安装包、镜像、文档）")
    parsers = [HttpParser]

    def taskCardClass(self, task: Task) -> type[TaskCard] | None:
        from .cards import HttpTaskCard
        return HttpTaskCard

    def optionCards(self, task: Task, parent: QWidget | None = None) -> list[OptionCard]:
        return buildOptionCards(task, parent)

    def editCards(self, task: Task, parent: QWidget | None = None) -> list[OptionCard]:
        return buildEditCards(task, parent)

