from __future__ import annotations

import asyncio
import os
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from loguru import logger

from app.i18n import N
from app.models.task import (
    Task, TaskError, TaskOptions, TaskStatus, TaskStep,
    toSafeFilename,
)
from app.platform.filesystem import deletePath
from http_pack.pack import probe
from http_pack.task import HttpTaskStep
from .decrypt import CHUNK, magicHint, makeKey, newDecryptor
from .extract import ExtractError, parseShareUrl

# 单次 Task Run 内直链被服务器永久拒绝后的换新预算：换新要走完整提取流程（分享页/验证码/探测），
# 直链与提取都异常时防热循环
MAX_LINK_REFRESHES = 3


def toExtractTaskError(error: ExtractError) -> TaskError:
    messages = {
        "invalid": N("TaskErrors", "分享链接无效或已失效"),
        "cookie": N("TaskErrors", "YiFile Cookie 未配置或已失效：请在浏览器打开分享页，从请求头复制 Cookie 粘贴到设置"),
        "network": N("TaskErrors", "分享页获取失败：{detail}"),
        "aborted": N("TaskErrors", "{detail}"),
        "captcha": N("TaskErrors", "{detail}"),
        "other": N("TaskErrors", "{detail}"),
    }
    message = messages.get(error.reason, N("TaskErrors", "{detail}"))
    return TaskError(message, detail=error.msg)


@dataclass(kw_only=True, eq=False)
class YifileTask(Task):
    packId: str = "yifile"
    canEdit = True
    # 直链在 YiFile CDN（dl3.yifile.com），按出口 IP 限速/冷却，须走代理池
    usesProxyPool = True
    # 本次 Task Run 的直链接力换新预算
    _linkRefreshBudget: int = field(default=0, init=False, repr=False)

    @property
    def linkStep(self) -> YifileLinkStep | None:
        return next((s for s in self.steps if isinstance(s, YifileLinkStep)), None)

    @property
    def downloadStep(self) -> HttpTaskStep | None:
        return next((s for s in self.steps if isinstance(s, HttpTaskStep)), None)

    @property
    def decryptStep(self) -> YifileDecryptStep | None:
        return next((s for s in self.steps if isinstance(s, YifileDecryptStep)), None)

    async def run(
        self,
        reportSpeed: Callable[[int], None],
        waitForSpeedLimit: Callable[[], Awaitable[None]],
    ) -> None:
        self._linkRefreshBudget = MAX_LINK_REFRESHES
        if (download := self.downloadStep) is not None:
            download.onLinkError = self._onLinkError
        await super().run(reportSpeed, waitForSpeedLimit)

    async def resolveDirectLink(self) -> None:
        """后台解析分享直链：分享页 ->（验证码）-> 直链 -> 探测，
        并更新任务名、大小与下载步骤；直链接力过期时由 _onLinkError 复用换新续传。"""
        from .captcha_dialog import askCaptcha
        from .config import yifileConfig
        from .extract import extract

        try:
            result = await extract(self.url, yifileConfig.cookie.value, askCaptcha)
        except ExtractError as e:
            raise toExtractTaskError(e) from e
        download = self.downloadStep
        if download is None:
            return
        # 直链与分享链接同域：沿用步骤上的身份（身份预设在解析时已注入）
        options = TaskOptions(url=result.dl3, headers=dict(download.headers),
                              clientProfile=download.clientProfile, userAgent=download.userAgent)
        file = await probe(options)
        key = parseShareUrl(self.url)[0]
        name = toSafeFilename(result.name or file.name, fallback=f"yifile_{key}")
        if name != self.name:
            self.setName(name)
            if self.onOutputChanged is not None:
                # 占位随新名迁移（冲突时由 store 序号改名），须先于下载步骤写盘完成
                self.onOutputChanged(self)
        self.fileSize = file.fileSize
        download.url = result.dl3
        download.fileSize = file.fileSize
        download.canUseRangeRequests = file.canUseRangeRequests
        download.lastModified = file.lastModified
        if result.encrypted and self.decryptStep is None:
            if result.password:
                step = YifileDecryptStep(stepIndex=download.stepIndex + 1, password=result.password)
                self.addStep(step)
                # 派发 Task Run 时已把当时存在的步骤置为 RUNNING；运行中新追加的步骤
                # 停在 WAITING，下载步完成后任务状态会塌缩为 WAITING 使 Task Run 退出，
                # 同步为 RUNNING 使其纳入本轮运行
                step.setStatus(TaskStatus.RUNNING)
            else:
                logger.warning("分享标记为加密但链接未携带密码，按未加密下载: {}", result.dl3)

    async def _onLinkError(self, status: int) -> bool:
        """直链被服务器永久拒绝（令牌过期、链接失效等）：重新解析直链，用新链接续传。

        成功换新返回 True（下载步骤重试）；预算耗尽或提取失败返回 False（任务按原错误失败）。"""
        if self._linkRefreshBudget <= 0:
            return False
        self._linkRefreshBudget -= 1
        logger.info("{} 直链被拒（HTTP {}），后台换新直链（本次 Run 剩余 {} 次）",
                    self.name, status, self._linkRefreshBudget)
        try:
            await self.resolveDirectLink()
        except Exception:
            logger.opt(exception=True).error("{} 换新直链失败", self.name)
            return False
        return True

    def relink(self, newTask: Task) -> None:
        if not isinstance(newTask, YifileTask):
            raise TaskError("该链接不能用于更换")
        old, new = self.downloadStep, newTask.downloadStep
        if old is None or new is None:
            raise TaskError("该链接不能用于更换")
        if not new.url:
            # 新链接是未解析的分享链接：内容无法校验，仅允许原任务尚无进度时更换；
            # 重置后由链接步骤后台重新解析（占位迁移由 Task Service 的编辑流程完成）
            if old.receivedBytes > 0:
                raise TaskError("新链接是未解析的分享链接，无法确认内容与原任务一致，请删除原任务后重新添加")
            self.url = newTask.url
            key = parseShareUrl(self.url)[0]
            self.setName(f"yifile_{key}")
            self.fileSize = 0
            if self.decryptStep is not None:
                self.removeStep(self.decryptStep)
            self.steps[self.steps.index(old)] = new
            new._bindTask(self)
            if self.linkStep is None:
                # 旧布局（无链接步骤）兼容：插入链接步骤，换链后由它后台重新解析
                link = YifileLinkStep(stepIndex=1)
                link._bindTask(self)
                self.steps.insert(self.steps.index(new), link)
                new.stepIndex = 2
            else:
                self.linkStep.reset()
            new.status = TaskStatus.WAITING
            new.progress = 0
            new.receivedBytes = 0
            self.updateStatus()
            return
        if not new.canUseRangeRequests:
            raise TaskError("该链接不能用于更换")
        if (self.fileSize <= 0 or new.fileSize != self.fileSize
                or (self.decryptStep is None) != (newTask.decryptStep is None)):
            raise TaskError("新链接的内容与原任务不同，请重新添加任务")
        new.status = TaskStatus.PAUSED if old.status in {TaskStatus.RUNNING, TaskStatus.FAILED} else old.status
        new.progress, new.receivedBytes = old.progress, old.receivedBytes
        self.steps[self.steps.index(old)] = new
        new._bindTask(self)
        if self.decryptStep is not None and newTask.decryptStep is not None:
            self.decryptStep.password = newTask.decryptStep.password
        self.url = newTask.url
        self.updateStatus()


@dataclass(kw_only=True)
class YifileLinkStep(TaskStep):
    """解析分享直链：分享页 ->（验证码）-> 直链 -> 探测。

    任务加入后由 Task Run 后台执行，不阻塞添加任务；
    直链已就位（重启续传、换链已解析）时立即完成。"""

    async def run(
        self,
        reportSpeed: Callable[[int], None],
        waitForSpeedLimit: Callable[[], Awaitable[None]],
    ) -> None:
        task: YifileTask = self.task
        if task.downloadStep is None or task.downloadStep.url:
            return
        await task.resolveDirectLink()


@dataclass(kw_only=True)
class YifileDecryptStep(TaskStep):
    """下载完成后原地解密：加密文件直接原子替换为解密结果，不留临时文件。

    断点续传：已解密的进度落在 partPath/decrypted，按 50MB 块边界回卷重解。
    """
    password: str = ""

    @property
    def outputPath(self) -> str:
        return self.task.outputPath if hasattr(self, "_task") else ""

    async def run(
        self,
        reportSpeed,
        waitForSpeedLimit,
    ) -> None:
        task: YifileTask = self.task
        src = Path(task.outputPath)
        if not src.is_file():
            raise TaskError(N("TaskErrors", "加密文件未找到：{path}"), path=str(src))
        total = src.stat().st_size
        if task.fileSize > 0 and total != task.fileSize:
            raise TaskError(
                N("TaskErrors", "加密文件大小不符（{actual} / {expected}），请重置任务重新下载"),
                actual=total, expected=task.fileSize,
            )

        part = task.partPath
        if part.is_file():
            deletePath(part)
        part.mkdir(parents=True, exist_ok=True)
        tmp = part / "decrypted"
        offset = tmp.stat().st_size if tmp.is_file() else 0
        if offset > total:
            deletePath(tmp)
            offset = 0
        # 块计数器只能从整块边界重现：末尾不完整块回卷重解
        boundary = offset - offset % CHUNK
        if boundary < offset:
            with open(tmp, "r+b") as f:
                f.truncate(boundary)
            offset = boundary

        key, base = makeKey(self.password)
        stop = threading.Event()
        state: dict = {"offset": offset, "error": None}

        def work():
            try:
                with open(src, "rb") as fi, open(tmp, "ab") as fo:
                    fi.seek(offset)
                    done = offset
                    chunkIndex = offset // CHUNK
                    decryptor = None
                    while done < total and not stop.is_set():
                        data = fi.read(CHUNK)
                        if not data:
                            break
                        if decryptor is None:
                            decryptor = newDecryptor(key, base, chunkIndex)
                        fo.write(decryptor.update(data))
                        fo.flush()
                        done += len(data)
                        state["offset"] = done
                        if len(data) < CHUNK:
                            break
                        chunkIndex += 1
                        decryptor = None
            except Exception as e:
                state["error"] = e

        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        try:
            lastOffset, lastTime = offset, time.monotonic()
            while worker.is_alive():
                await asyncio.sleep(0.2)
                current = state["offset"]
                now = time.monotonic()
                if current != lastOffset:
                    self.speed = int((current - lastOffset) / max(now - lastTime, 1e-6))
                    lastOffset, lastTime = current, now
                self.receivedBytes = current
                self.progress = current / total * 100 if total else 0
            if state["error"] is not None:
                raise state["error"]
            if state["offset"] < total:
                raise TaskError(N("TaskErrors", "解密中断"))
        except asyncio.CancelledError:
            stop.set()
            worker.join()
            self.setStatus(TaskStatus.PAUSED)
            raise
        except BaseException:
            stop.set()
            worker.join()
            raise

        if tmp.stat().st_size != total:
            raise TaskError(N("TaskErrors", "解密不完整"))
        # 魔数仅作提示：算法无完整性校验，部分文件格式无已知魔数
        with open(tmp, "rb") as f:
            hint = magicHint(f.read(16))
        if hint:
            logger.info("{} 解密后魔数匹配: {}", task.name, hint)
        else:
            logger.warning("{} 解密后未匹配已知魔数（密码可能不正确）", task.name)

        mtime = src.stat().st_mtime
        os.replace(tmp, src)  # 原子替换：加密文件直接变为解密文件，临时加密文件随之消失
        try:
            os.utime(src, (mtime, mtime))
        except OSError as e:
            logger.opt(exception=e).warning("恢复文件修改时间失败 {}", src)
        deletePath(part)
        self.receivedBytes = total
