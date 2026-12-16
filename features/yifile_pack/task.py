from __future__ import annotations

import asyncio
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from loguru import logger

from app.i18n import N
from app.models.task import Task, TaskError, TaskStatus, TaskStep
from app.platform.filesystem import deletePath
from http_pack.task import HttpTaskStep
from .decrypt import CHUNK, magicHint, makeKey, newDecryptor


@dataclass(kw_only=True, eq=False)
class YifileTask(Task):
    packId: str = "yifile"
    canEdit = True
    # 直链在 YiFile CDN（dl3.yifile.com），按出口 IP 限速/冷却，须走代理池
    usesProxyPool = True

    @property
    def downloadStep(self) -> HttpTaskStep:
        return self.steps[0]

    @property
    def decryptStep(self) -> YifileDecryptStep | None:
        return next((s for s in self.steps if isinstance(s, YifileDecryptStep)), None)

    def relink(self, newTask: Task) -> None:
        if not isinstance(newTask, YifileTask):
            raise TaskError("该链接不能用于更换")
        old, new = self.downloadStep, newTask.downloadStep
        if not new.canUseRangeRequests:
            raise TaskError("该链接不能用于更换")
        if (self.fileSize <= 0 or new.fileSize != self.fileSize
                or (self.decryptStep is None) != (newTask.decryptStep is None)):
            raise TaskError("新链接的内容与原任务不同，请重新添加任务")
        new.status = TaskStatus.PAUSED if old.status in {TaskStatus.RUNNING, TaskStatus.FAILED} else old.status
        new.progress, new.receivedBytes = old.progress, old.receivedBytes
        new._bindTask(self)
        if self.decryptStep is not None and newTask.decryptStep is not None:
            self.decryptStep.password = newTask.decryptStep.password
        self.url = newTask.url
        self.steps[0] = new
        self.updateStatus()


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
