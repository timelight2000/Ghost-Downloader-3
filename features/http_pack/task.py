from __future__ import annotations

import asyncio
import errno
import os
import sys
from asyncio import TaskGroup, CancelledError
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import field, dataclass
from pathlib import Path
from struct import unpack, pack

from loguru import logger
from wreq import HeaderMap

from app.client import buildClient, toEmulation
from app.config.cfg import cfg
from app.models.task import Task, TaskError, TaskStep, TaskStatus, SpecialFileSize
from app.platform.file_writer import FileWriter
from .proxy_pool import (
    MAX_POOL_SUBWORKERS, MIN_WINDOW_BYTES, STRIKE_LIMIT, WINDOW_SECONDS,
    ProxyEntry, ProxyPool, getProxyPool, maskProxyUrl,
)

STREAM_READ_TIMEOUT = 30
# 等待响应头的硬上限：wreq 的 read_timeout 覆盖"等待响应"，但若客户端在发请求
# 前的内部阶段挂起（实测出现过 TCP 已建立、请求始终未发出、连接悬置数分钟），
# 外层再兜一层，确保分片必然超时换代理而不是永久冻结在 0 字节
RESPONSE_TIMEOUT = 90
MAX_BAD_RANGE_RESPONSES = 3
# 确认文件大小阶段：200 的 content-length 与探测值不符且小于此值，判定为 CDN
# "出口 IP 冷却"错误页（如 YiFile 的 592 字节冷却页）；不小于此值视为服务端文件已更新
SMALL_DRIFT_MAX = 1024 * 1024
# 段大小下限：任何拆分（首拆/补满/再拆）都须让每段严格大于此值，
# 否则小文件会被拆出 10KB 以下的碎段，每段白占一条代理连接
MIN_SEGMENT_BYTES = 10 * 1024
PERMANENT_STATUS = frozenset({400, 401, 403, 404, 405, 410, 451})
FATAL_IO_ERRNO = frozenset({errno.ENOSPC, errno.EDQUOT, errno.EROFS, errno.EIO})


class PermanentDownloadError(Exception):
    def __init__(self, status: int):
        super().__init__(f"HTTP {status}")
        self.status = status


class RangeNotSupportedError(Exception):
    pass


def matchRange(contentRange: bytes, start: int, end: int, total: int | None) -> bool:
    """RFC 9110 §14.4"""
    unit, _, spec = contentRange.strip().partition(b" ")
    span, _, size = spec.partition(b"/")
    first, _, last = span.partition(b"-")
    if unit.lower() != b"bytes" or not (first.isdigit() and last.isdigit() and size.isdigit()):
        return False
    return int(first) == start and start <= int(last) <= end and total in {None, int(size)}


@dataclass(eq=False)
class HttpSubworker:
    index: int
    start: int
    end: int
    receivedBytes: int = 0

    @property
    def position(self) -> int:
        return self.start + self.receivedBytes


@dataclass
class _SwProxyState:
    """池模式下分片的代理运行时状态（不序列化）。"""
    entry: ProxyEntry
    windowStart: float = 0.0
    windowBasePos: int = 0
    windowed: bool = True
    swap: bool = False


@dataclass(kw_only=True, eq=False)
class HttpTask(Task):
    packId: str = "http"
    canEdit = True

    def relink(self, newTask: Task) -> None:
        if newTask.packId not in {"http", "github", "zip", "ffmpeg"}:
            raise TaskError("该链接不能用于更换")
        old, new = self.steps[0], newTask.steps[0]
        if not new.canUseRangeRequests:
            raise TaskError("该链接不能用于更换")
        if self.fileSize <= 0 or new.fileSize != self.fileSize:
            raise TaskError("新链接的内容与原任务不同，请重新添加任务")
        if type(new) is not HttpTaskStep and newTask.packId != "github":
            new = HttpTaskStep(
                stepIndex=old.stepIndex,
                url=new.url,
                fileSize=new.fileSize,
                headers=dict(new.headers),
                clientProfile=new.clientProfile,
                userAgent=new.userAgent,
                subworkerCount=new.subworkerCount,
                canUseRangeRequests=new.canUseRangeRequests,
                lastModified=new.lastModified,
            )
        new.status = TaskStatus.PAUSED if old.status in {TaskStatus.RUNNING, TaskStatus.FAILED} else old.status
        new.progress, new.receivedBytes = old.progress, old.receivedBytes
        new._bindTask(self)
        self.url = newTask.url
        self.packId = "github" if newTask.packId == "github" or type(new) is not HttpTaskStep else "http"
        self.steps[0] = new
        self.updateStatus()


@dataclass(kw_only=True)
class HttpTaskStep(TaskStep):
    url: str = ""
    fileSize: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    clientProfile: str = ""
    userAgent: str = ""
    subworkerCount: int = 8
    canUseRangeRequests: bool = False
    httpByteOffset: int = 0
    lastModified: str = ""
    # 链接被服务器永久拒绝时的换新钩子：所属 Task（如 YiFile 分享）换新直链后返回 True，
    # 本步骤用新链接重试；None 表示不换（按原错误失败）
    onLinkError: Callable[[int], Awaitable[bool]] | None = field(default=None, init=False, repr=False)
    filePath: str = ""
    isAccelerated: bool = False
    isFinishing: bool = field(default=False, init=False, repr=False)
    subworkers: list[HttpSubworker] = field(default_factory=list, repr=False)
    _proxyPool: ProxyPool | None = field(default=None, init=False, repr=False)
    _swProxyState: dict[HttpSubworker, _SwProxyState] = field(default=None, init=False, repr=False)

    def rangeStep(self, start: int, end: int, path: Path) -> HttpTaskStep:
        isSmall = end - start < cfg.maxReassignSize.value * 1024
        step = HttpTaskStep(
            stepIndex=self.stepIndex,
            url=self.url,
            headers=dict(self.headers),
            clientProfile=self.clientProfile,
            userAgent=self.userAgent,
            subworkerCount=1 if isSmall else self.subworkerCount,
            canUseRangeRequests=True,
            httpByteOffset=start,
            fileSize=end - start,
            filePath=str(path),
        )
        step._bindTask(self.task)
        return step

    @property
    def canPause(self) -> bool:
        return self.canUseRangeRequests

    def finish(self) -> None:
        """可从任意线程调用，读循环在下一个数据块或读超时时收尾。"""
        self.isFinishing = True

    def setOptions(self, options: dict) -> None:
        if "headers" in options:
            self.headers = options["headers"]
        if "clientProfile" in options:
            self.clientProfile = options["clientProfile"]
        if "userAgent" in options:
            self.userAgent = options["userAgent"]
        if "subworkerCount" in options:
            self.subworkerCount = options["subworkerCount"]

    @property
    def outputPath(self) -> str:
        return self.filePath or self.task.outputPath

    @property
    def recordPath(self) -> Path:
        return Path(f"{self.outputPath}.ghd")

    def _loadRecord(self) -> list[HttpSubworker]:
        if not self.recordPath.exists():
            return []
        try:
            subworkers = []
            with open(self.recordPath, "rb") as f:
                index = 0
                while data := f.read(24):
                    start, position, end = unpack("<QQQ", data)
                    subworkers.append(HttpSubworker(
                        index=index, start=start, end=end,
                        receivedBytes=position - start,
                    ))
                    index += 1
            return subworkers
        except Exception as e:
            logger.opt(exception=e).error("恢复下载分片失败 {}", self.outputPath)
            return []

    def _buildSubworkers(self) -> list[HttpSubworker]:
        if not self.canUseRangeRequests:
            return [HttpSubworker(index=0, start=0, end=SpecialFileSize.NOT_SUPPORTED)]

        if self.fileSize == SpecialFileSize.UNKNOWN:
            return [HttpSubworker(index=0, start=0, end=SpecialFileSize.UNKNOWN)]

        # 其余分片待首个响应到达后再拆分
        return [HttpSubworker(index=0, start=0, end=self.fileSize - 1)]

    def _deleteRecord(self) -> None:
        try:
            if self.recordPath.is_file() or self.recordPath.is_symlink():
                self.recordPath.unlink()
        except Exception as e:
            logger.opt(exception=e).error("删除进度文件失败 {}", self.recordPath)

    def _splitSlowest(self, count: int = 2) -> list[HttpSubworker]:
        slowest = max(self.subworkers, key=lambda sw: sw.end - sw.position + 1)
        remainingBytes = slowest.end - slowest.position + 1
        count = min(count, remainingBytes)
        # 每段严格大于 MIN_SEGMENT_BYTES：小文件限制段数，防拆出 10KB 以下碎段
        count = min(count, remainingBytes // (MIN_SEGMENT_BYTES + 1))
        if count < 2:
            return []

        base, remainder = divmod(remainingBytes, count)
        oldEnd = slowest.end
        slowest.end = slowest.position + base + remainder - 1

        newSubworkers = []
        start = slowest.end + 1
        for _ in range(count - 1):
            newSubworkers.append(HttpSubworker(index=len(self.subworkers) + len(newSubworkers), start=start, end=start + base - 1))
            start += base
        newSubworkers[-1].end = oldEnd
        index = self.subworkers.index(slowest) + 1
        self.subworkers[index:index] = newSubworkers
        return newSubworkers

    def _emptyRightOf(self, subworker: HttpSubworker) -> HttpSubworker | None:
        """右侧分片尚未收到数据时返回它。"""
        index = self.subworkers.index(subworker) + 1
        if index < len(self.subworkers) and not self.subworkers[index].receivedBytes:
            return self.subworkers[index]
        return None

    def _spawnSubworker(self, subworker: HttpSubworker, writer: FileWriter) -> None:
        """起分片任务并登记句柄：失败重试路径据此判断左侧分片是否还活着。"""
        self._swTasks[subworker] = self._taskGroup.create_task(
            self._runSubworker(subworker, writer))

    def _reassignSubworker(self, count: int = 2) -> None:
        if self.fileSize <= 0:
            return
        slowest = max(self.subworkers, key=lambda sw: sw.end - sw.position + 1)
        if slowest.end - slowest.position + 1 < cfg.maxReassignSize.value * 1024:
            return
        for newSw in self._splitSlowest(self._poolAdjustedCount(count)):
            self._spawnSubworker(newSw, self._writer)

    def _autoSpeedUp(self) -> None:
        if self.isAccelerated or not cfg.autoSpeedUp.value:
            return

        self._speedHistory.append(self.speed)
        if len(self._speedHistory) > 5:
            self._speedHistory.pop(0)
        if len(self._speedHistory) < 5:
            return

        avgSpeed = sum(self._speedHistory) / len(self._speedHistory)
        if avgSpeed == 0:
            return

        maxDeviation = max(abs(s - avgSpeed) / avgSpeed for s in self._speedHistory)
        if maxDeviation > 0.15:
            return

        if self._accelCheckTime == 0:
            self._accelInitialWorkers = len(self.subworkers)
            self._accelInitialSpeed = avgSpeed
            self._accelCheckTime = asyncio.get_running_loop().time()
            for _ in range(4):
                self._reassignSubworker()
        else:
            elapsed = asyncio.get_running_loop().time() - self._accelCheckTime
            if elapsed <= 5:
                return

            workerRatio = (len(self.subworkers) - self._accelInitialWorkers) / self._accelInitialWorkers
            speedRatio = (avgSpeed - self._accelInitialSpeed) / self._accelInitialSpeed

            # 新分片均被拒绝时，同样视为加速无效
            if workerRatio <= 0 or speedRatio < 0.8 * workerRatio:
                self.isAccelerated = True
                logger.info("自动加速已禁用，subworker 增加比: {:.2%}, 速度提升比: {:.2%}",
                            workerRatio, speedRatio)
            else:
                self._accelCheckTime = 0
                logger.info("继续自动加速，subworker 增加比: {:.2%}, 速度提升比: {:.2%}",
                            workerRatio, speedRatio)

    def _activeSubworkerCount(self) -> int:
        """正在下载的分片数：未完成且未退出。

        绑定代理失败而退出的分片不占代理，其区间由左侧过读并入，不占并发名额；
        已完成的分片同样不计。
        """
        count = 0
        for sw in self.subworkers:
            if sw.position > sw.end:
                continue
            task = self._swTasks.get(sw)
            if task is None or not task.done():
                count += 1
        return count

    def _poolAdjustedCount(self, requested: int) -> int:
        """池模式：拆分出的新分片数受代理池限制（总体并发上限 MAX_POOL_SUBWORKERS）。

        _splitSlowest(count) 把最慢分片改写为 count 片：最慢分片自身复用已有代理，
        只有 count-1 个新分片需要新代理，故上限各 +1。
        """
        pool = self._proxyPool
        if pool is None:
            return requested
        cap = min(MAX_POOL_SUBWORKERS, pool.total_count())
        active = self._activeSubworkerCount()
        return max(0, min(requested, cap - active + 1, pool.available_count() + 1))

    def _targetSubworkerCount(self) -> int:
        """目标段数：池模式补满到 min(100, 可用代理数)；非池模式保持用户设置的并发数。"""
        pool = self._proxyPool
        if pool is None:
            return self.subworkerCount
        return min(MAX_POOL_SUBWORKERS, pool.non_blacklisted_count())

    def _topUpSubworkers(self) -> None:
        """池模式：段数低于目标时持续拆分最慢段补满（监控循环每秒调用一次）。

        不做"提速判定"：各代理速度差异大，"加段不提速"是慢代理噪声而非停止加段
        的信号；并发由目标与空闲代理数封顶，失败段由左侧过读并入兜底，补满恒安全。
        不支持 Range 时无段可拆（单流下载），且此时首个 tick 先于主拆分循环运行，
        拆分会造成重复分片。
        """
        if (self._proxyPool is None or not self.canUseRangeRequests
                or not cfg.autoSpeedUp.value):
            return
        target = self._targetSubworkerCount()
        active = self._activeSubworkerCount()
        if active >= target:
            return
        # 最慢段拆成 k 份需 k-1 个新代理：gap+1 表示"尽量补齐差距"，
        # 空闲代理不足时由 _poolAdjustedCount 收敛（0 空闲则本次不拆）
        self._reassignSubworker(target - active + 1)

    def _bindProxy(self, subworker: HttpSubworker) -> _SwProxyState | None:
        """池模式：为分片绑定代理。非池模式返回 None；无空闲代理时分片直接退出，区间由左侧分片并入。"""
        pool = self._proxyPool
        if pool is None:
            return None
        entry = pool.try_acquire()
        if entry is None:
            if subworker.index == 0:
                raise TaskError("代理池为空，请检查 proxy.txt")
            return None
        state = _SwProxyState(
            entry=entry,
            windowStart=asyncio.get_running_loop().time(),
            windowBasePos=subworker.receivedBytes,
        )
        self._swProxyState[subworker] = state
        return state

    def _releaseProxy(self, subworker: HttpSubworker, state: _SwProxyState | None, completed: bool) -> None:
        """分片退出：完成 +1 并标 proven，其余场景中立释放。"""
        self._swProxyState.pop(subworker, None)
        if state is not None and state.entry is not None and self._proxyPool is not None:
            self._proxyPool.release(state.entry, True if completed else None)
            state.entry = None

    async def _rotateProxy(self, subworker: HttpSubworker, state: _SwProxyState, proxyOk: bool) -> None:
        """异常后重试：归还旧代理（代理无过错则中性，无响应且无数据则标黑），抽取新代理从当前偏移继续。"""
        pool = self._proxyPool
        old = state.entry
        state.entry = None  # 先解绑：抽取失败抛出时，finally 不会重复归还
        pool.release(old, None if proxyOk else False)
        new = pool.try_acquire(exclude=old) or pool.try_acquire()
        if new is None:
            raise TaskError("代理池为空，请检查 proxy.txt")
        state.entry = new
        state.windowStart = asyncio.get_running_loop().time()
        state.windowBasePos = subworker.receivedBytes
        if proxyOk:
            # 服务器侧问题（限流、状态码异常）：沿用 5 秒退避，避免热循环压垮服务器
            await asyncio.sleep(5)
        logger.info("分片 {} 切换代理 {} -> {}", subworker.index,
                    maskProxyUrl(old.url), maskProxyUrl(new.url))

    def _performProxySwap(self, subworker: HttpSubworker, state: _SwProxyState) -> None:
        """监控判定代理慢：标黑并切换，从当前偏移继续 Range。"""
        pool = self._proxyPool
        old = state.entry
        state.swap = False
        state.entry = None  # 先解绑：抽取失败抛出时，finally 不会重复归还
        pool.release(old, False)
        new = pool.try_acquire(exclude=old) or pool.try_acquire()
        if new is None:
            raise TaskError("代理池为空，请检查 proxy.txt")
        state.entry = new
        state.windowStart = asyncio.get_running_loop().time()
        state.windowBasePos = subworker.receivedBytes
        logger.info("分片 {} 速度不足，代理标黑并切换 {} -> {}", subworker.index,
                    maskProxyUrl(old.url), maskProxyUrl(new.url))

    def _evalProxyWindows(self) -> None:
        """池模式：评估各分片下载窗口，数据不足时请求换代理。

        全局限速开启期间窗口冻结（单连接速度会被限速压低，评估会误杀好代理）。
        """
        pool = self._proxyPool
        if pool is None:
            return
        pool.reload_if_changed()
        now = asyncio.get_running_loop().time()
        for subworker, state in list(self._swProxyState.items()):
            if state.entry is None or not state.windowed or subworker not in self.subworkers:
                continue
            # UNKNOWN 大小的分片 end 是哨兵值，position>end 不是完成判据（退出时 _releaseProxy 会移除状态）
            if subworker.end != SpecialFileSize.UNKNOWN and subworker.position > subworker.end:
                continue
            if cfg.isSpeedLimitEnabled.value:
                state.windowStart = now
                state.windowBasePos = subworker.receivedBytes
                continue
            if now - state.windowStart < WINDOW_SECONDS:
                continue
            windowBytes = subworker.receivedBytes - state.windowBasePos
            state.windowStart = now
            state.windowBasePos = subworker.receivedBytes
            if windowBytes == 0:
                state.swap = True
            elif windowBytes < MIN_WINDOW_BYTES:
                if pool.noteStrike(state.entry) >= STRIKE_LIMIT:
                    state.swap = True
            else:
                pool.clearStrikes(state.entry)

    async def _supervise(self, writer: FileWriter) -> None:
        recordFile = None
        if self.canUseRangeRequests:
            recordFile = open(self.recordPath, "r+b" if self.recordPath.exists() else "wb")
        try:
            self.receivedBytes = sum(sw.receivedBytes for sw in self.subworkers)
            while True:
                if recordFile is not None and self.canUseRangeRequests:
                    data = tuple(
                        val for sw in self.subworkers
                        for val in (sw.start, sw.position, sw.end)
                    )
                    await writer.flush()
                    recordFile.seek(0)
                    recordFile.write(pack("<" + "Q" * len(data), *data))
                    recordFile.flush()
                    recordFile.truncate()

                receivedBytes = sum(sw.receivedBytes for sw in self.subworkers)
                self.speed = receivedBytes - self.receivedBytes
                self.receivedBytes = receivedBytes
                if self.fileSize > 0:
                    self.progress = (receivedBytes / self.fileSize) * 100
                else:
                    self.progress = 0

                self._evalProxyWindows()
                if self._proxyPool is None:
                    self._autoSpeedUp()
                else:
                    self._topUpSubworkers()
                await asyncio.sleep(1)
        except CancelledError:
            pass
        finally:
            self.receivedBytes = sum(sw.receivedBytes for sw in self.subworkers)
            if self.fileSize > 0:
                self.progress = (self.receivedBytes / self.fileSize) * 100
            if recordFile is not None:
                recordFile.close()

    async def _runSubworker(self, subworker: HttpSubworker, writer: FileWriter) -> None:
        if self.canUseRangeRequests and self.fileSize == SpecialFileSize.UNKNOWN:
            badRangeCount = 0
            state = self._bindProxy(subworker)
            if state is None and self._proxyPool is not None:
                return
            completed = False
            try:
                while True:
                    if state is not None and state.swap:
                        self._performProxySwap(subworker, state)
                    client = buildClient(
                        emulation=self._emulation,
                        headers=self.headers or None,
                        userAgent=self.userAgent or None,
                        sourceUserAgent=self._sourceUa,
                        readTimeout=STREAM_READ_TIMEOUT,
                        proxyUrl=state.entry.url if state is not None else None,
                    )
                    attemptBytes = 0
                    gotResponse = False
                    try:
                        httpPos = self.httpByteOffset + subworker.position
                        headers = {"range": f"bytes={httpPos}-", "accept-encoding": "identity"}
                        response = await asyncio.wait_for(
                            client.get(self._effectiveUrl, headers=headers), timeout=RESPONSE_TIMEOUT)
                        gotResponse = True
                        try:
                            status = response.status.as_int()
                            if status in PERMANENT_STATUS or response.headers.contains_key("cf-mitigated"):
                                raise PermanentDownloadError(status)
                            if status == 200:
                                if not subworker.receivedBytes:
                                    raise RangeNotSupportedError()
                                badRangeCount += 1
                                if badRangeCount >= MAX_BAD_RANGE_RESPONSES:
                                    raise TaskError("服务器返回了异常的范围响应")
                                raise Exception("范围请求返回异常响应，状态码：200")
                            if status != 206:
                                raise Exception(f"服务器拒绝了范围请求，状态码：{status}")
                            badRangeCount = 0
                            streamDone = True
                            async for chunk in response.stream():
                                # 服务器发送 HTTP trailer 时，wreq 在流末尾以 HeaderMap 交出
                                if isinstance(chunk, HeaderMap) or not chunk:
                                    continue
                                await writer.write(subworker.position, chunk)
                                subworker.receivedBytes += len(chunk)
                                attemptBytes += len(chunk)
                                self._reportSpeed(len(chunk))
                                await self._waitForSpeedLimit()
                                if state is not None and state.swap:
                                    streamDone = False
                                    break
                        finally:
                            response.close()
                        if streamDone:
                            completed = True
                            break
                    except CancelledError:
                        raise
                    except (PermanentDownloadError, RangeNotSupportedError, TaskError):
                        raise
                    except Exception as e:
                        if isinstance(e, OSError) and e.errno in FATAL_IO_ERRNO:
                            raise
                        if state is not None:
                            await self._rotateProxy(subworker, state, attemptBytes > 0 or gotResponse)
                        else:
                            logger.opt(exception=e).error("下载分片失败，将在 5 秒后重试 {}", self.outputPath)
                            await asyncio.sleep(5)
                    finally:
                        client.close()
            finally:
                self._releaseProxy(subworker, state, completed)

        elif not self.canUseRangeRequests:
            state = self._bindProxy(subworker)
            if state is None and self._proxyPool is not None:
                return
            # 非 Range 流无法中途换代理续传，不参与窗口监控
            if state is not None:
                state.windowed = False
            completed = False
            try:
                while True:
                    client = buildClient(
                        emulation=self._emulation,
                        headers=self.headers or None,
                        userAgent=self.userAgent or None,
                        sourceUserAgent=self._sourceUa,
                        readTimeout=STREAM_READ_TIMEOUT,
                        proxyUrl=state.entry.url if state is not None else None,
                    )
                    attemptBytes = 0
                    gotResponse = False
                    try:
                        response = await asyncio.wait_for(
                            client.get(self._effectiveUrl), timeout=RESPONSE_TIMEOUT)
                        gotResponse = True
                        try:
                            status = response.status.as_int()
                            if status in PERMANENT_STATUS or response.headers.contains_key("cf-mitigated"):
                                raise PermanentDownloadError(status)
                            if status != 200:
                                raise Exception(f"服务器返回了异常状态码：{status}")
                            await writer.truncate(0)
                            subworker.receivedBytes = 0
                            async for chunk in response.stream():
                                if isinstance(chunk, HeaderMap) or not chunk:
                                    continue
                                await writer.write(subworker.receivedBytes, chunk)
                                subworker.receivedBytes += len(chunk)
                                attemptBytes += len(chunk)
                                self._reportSpeed(len(chunk))
                                await self._waitForSpeedLimit()
                                if self.isFinishing:
                                    break
                        finally:
                            response.close()
                        await writer.truncate(subworker.receivedBytes)
                        completed = True
                        break
                    except CancelledError:
                        raise
                    except PermanentDownloadError:
                        raise
                    except Exception as e:
                        if isinstance(e, OSError) and e.errno in FATAL_IO_ERRNO:
                            raise
                        if self.isFinishing:
                            await writer.truncate(subworker.receivedBytes)
                            completed = True
                            break
                        if subworker.receivedBytes > 0:
                            await writer.truncate(subworker.receivedBytes)
                            raise TaskError("连接已中断，已下载的内容已保留（{detail}）", detail=str(e) or type(e).__name__) from e
                        if state is not None:
                            # 收到了响应说明代理本身工作正常（状态码异常是服务器行为），中性归还
                            await self._rotateProxy(subworker, state, gotResponse)
                        else:
                            logger.opt(exception=e).error("下载分片失败，将在 5 秒后重试 {}", self.outputPath)
                            await asyncio.sleep(5)
                    finally:
                        client.close()
            finally:
                self._releaseProxy(subworker, state, completed)

        else:
            badRangeCount = 0
            state = self._bindProxy(subworker)
            if state is None and self._proxyPool is not None:
                return
            try:
                while True:
                    # 已被左侧分片并入
                    if subworker not in self.subworkers:
                        return
                    while subworker.end < subworker.position and (right := self._emptyRightOf(subworker)):
                        subworker.end = right.end
                        self.subworkers.remove(right)
                    if subworker.position > subworker.end:
                        break
                    if state is not None and state.swap:
                        self._performProxySwap(subworker, state)
                    client = buildClient(
                        emulation=self._emulation,
                        headers=self.headers or None,
                        userAgent=self.userAgent or None,
                        sourceUserAgent=self._sourceUa,
                        readTimeout=STREAM_READ_TIMEOUT,
                        proxyUrl=state.entry.url if state is not None else None,
                    )
                    attemptBytes = 0
                    gotResponse = False
                    try:
                        # https://github.com/XiaoYouChR/Ghost-Downloader-3/issues/888
                        shouldConfirmFileSize = isinstance(self.task, HttpTask) and self.subworkers == [subworker] and subworker.position == 0
                        httpPos = self.httpByteOffset + subworker.position
                        # 请求至 Step 末尾，以便直接并入右侧分片
                        httpEnd = self.httpByteOffset + self.fileSize - 1
                        headers = {"accept-encoding": "identity"}
                        if not shouldConfirmFileSize:
                            headers["range"] = f"bytes={httpPos}-{httpEnd}"
                        response = await asyncio.wait_for(
                            client.get(self._effectiveUrl, headers=headers), timeout=RESPONSE_TIMEOUT)
                        gotResponse = True
                        try:
                            # 请求在途时可能已被左侧并入，先于状态码检查直接丢弃响应
                            if subworker not in self.subworkers:
                                return
                            status = response.status.as_int()
                            if status in PERMANENT_STATUS or response.headers.contains_key("cf-mitigated"):
                                raise PermanentDownloadError(status)
                            if shouldConfirmFileSize:
                                if status != 200:
                                    raise Exception(f"服务器返回了异常状态码：{status}")
                                length = bytes(response.headers.get("content-length") or b"")
                                if length.isdigit():
                                    serverSize = int(length)
                                    # 冷却错误页比真实文件小得多：变小的响应不信任，换代理重试；
                                    # 变大视为服务端文件已更新，信任新大小，
                                    # 但 <1MB 的 html 响应可能是比小文件更大的错误页，仍不信任
                                    contentType = bytes(response.headers.get("content-type") or b"").lower()
                                    if (0 < serverSize < SMALL_DRIFT_MAX and self.fileSize > 0
                                            and serverSize != self.fileSize
                                            and (serverSize < self.fileSize or b"text/html" in contentType)):
                                        raise Exception(
                                            f"服务器返回了 {serverSize} 字节的响应，与探测的 {self.fileSize} 字节不符，疑似冷却错误页")
                                    self.fileSize = self.task.fileSize = serverSize
                                    if self.fileSize == 0:
                                        await writer.truncate(0)
                                        return
                                    subworker.end = self.fileSize - 1
                                    await writer.truncate(self.fileSize)
                                else:
                                    # 缺少 Content-Length 时无法校验 Range
                                    self.canUseRangeRequests = False
                                    self.fileSize = self.task.fileSize = SpecialFileSize.UNKNOWN
                                    subworker.end = sys.maxsize
                            else:
                                total = self.fileSize if isinstance(self.task, HttpTask) else None
                                if status == 206 and matchRange(bytes(response.headers.get("content-range") or b""), httpPos, httpEnd, total):
                                    self._isRangeConfirmed = True
                                    badRangeCount = 0
                                elif status in {200, 206}:
                                    if not subworker.receivedBytes and self.subworkers[0] is not subworker:
                                        raise Exception(f"范围请求返回异常响应，状态码：{status}")
                                    # 已证实 206、局部区间下载，或已有进度时仅收到 200 -> 绝不清盘，重试满上限后保进度报错
                                    if self._isRangeConfirmed or self.httpByteOffset > 0 or (
                                        status == 200 and any(sw.receivedBytes > 0 for sw in self.subworkers)
                                    ):
                                        badRangeCount += 1
                                        if badRangeCount >= MAX_BAD_RANGE_RESPONSES:
                                            raise TaskError("服务器返回了异常的范围响应")
                                        raise Exception(f"范围请求返回异常响应，状态码：{status}")
                                    raise RangeNotSupportedError()
                                else:
                                    raise Exception(f"服务器拒绝了范围请求，状态码：{status}")
                            self._effectiveUrl = str(response.url)
                            if len(self.subworkers) == 1 and self.canUseRangeRequests:
                                for newSw in self._splitSlowest(self._poolAdjustedCount(self._targetSubworkerCount())):
                                    self._spawnSubworker(newSw, writer)
                            async for chunk in response.stream():
                                if isinstance(chunk, HeaderMap) or not chunk:
                                    continue
                                if subworker not in self.subworkers:
                                    return
                                while subworker.end < subworker.position + len(chunk) and (right := self._emptyRightOf(subworker)):
                                    subworker.end = right.end
                                    self.subworkers.remove(right)
                                remaining = subworker.end - subworker.position + 1
                                if remaining <= 0:
                                    break
                                view = memoryview(chunk)[:remaining] if len(chunk) > remaining else chunk
                                await writer.write(subworker.position, view)
                                if subworker not in self.subworkers:
                                    return
                                subworker.receivedBytes += len(view)
                                attemptBytes += len(view)
                                self._reportSpeed(len(view))
                                await self._waitForSpeedLimit()
                                if subworker.position > subworker.end or self.isFinishing or (state is not None and state.swap):
                                    break
                        finally:
                            response.close()

                        if not self.canUseRangeRequests:
                            await writer.truncate(subworker.position)
                            return
                        if subworker.position > subworker.end:
                            subworker.receivedBytes = subworker.end - subworker.start + 1

                    except CancelledError:
                        raise
                    except (PermanentDownloadError, RangeNotSupportedError, TaskError):
                        raise
                    except Exception as e:
                        if isinstance(e, OSError) and e.errno in FATAL_IO_ERRNO:
                            raise
                        if self.isFinishing and not self.canUseRangeRequests:
                            await writer.truncate(subworker.position)
                            return
                        if not self.canUseRangeRequests:
                            if subworker.receivedBytes > 0:
                                await writer.truncate(subworker.position)
                                raise TaskError("连接已中断，已下载的内容已保留（{detail}）", detail=str(e) or type(e).__name__) from e
                            raise RangeNotSupportedError() from e
                        # 服务器限流时仅拒绝新连接，尚未收到数据的分片留待左侧分片并入：
                        # 左侧任意位置只要有存活分片，它过读时就会连续并入右侧所有空分片
                        # （已退出的空分片可被跨过；已退出的非空分片必已 TaskError 终结任务），
                        # 本分片区间必被覆盖；左侧全部退出则无人并入，须照常轮换重试——
                        # 否则整段区间无人认领，任务 0 字节静默挂死
                        # （实测 19 分片 7 代理启动风暴时曾整群退出）
                        if not subworker.receivedBytes and self.subworkers[0] is not subworker:
                            myIndex = self.subworkers.index(subworker)
                            anchorAlive = any(
                                (t := self._swTasks.get(sw)) is not None and not t.done()
                                for sw in self.subworkers[:myIndex])
                            if anchorAlive:
                                logger.info("分片请求失败，留待左侧分片并入 {}: {}", self.outputPath, e)
                                return
                        if state is not None:
                            await self._rotateProxy(subworker, state, attemptBytes > 0 or gotResponse)
                        else:
                            logger.opt(exception=e).error("下载分片失败，将在 5 秒后重试 {}", self.outputPath)
                            await asyncio.sleep(5)
                    finally:
                        client.close()
            finally:
                self._releaseProxy(subworker, state, subworker.position > subworker.end)

            self._reassignSubworker()

    async def run(
        self,
        reportSpeed: Callable[[int], None],
        waitForSpeedLimit: Callable[[], Awaitable[None]],
    ) -> None:
        self._reportSpeed = reportSpeed
        self._waitForSpeedLimit = waitForSpeedLimit
        self._speedHistory: list[int] = []
        self._accelCheckTime = 0
        shouldDeleteRecord = False

        profile = self.clientProfile or cfg.clientProfile.value
        self._sourceUa = (
            next((v for k, v in self.headers.items() if k.lower() == "user-agent"), "")
            if profile == "auto" and not self.userAgent else ""
        )
        self._emulation = toEmulation(profile, self._sourceUa)
        self._effectiveUrl = self.url
        self.isFinishing = False
        # 黑名单在探测阶段（pack.py probe）按新任务重置，这里不重置，探测发现的死代理继续保护本任务下载
        # github 换链后 packId 变为 github（release CDN 无按 IP 限速），不启用池
        self._proxyPool = getProxyPool() if self.task.packId == "http" or self.task.usesProxyPool else None
        self._swProxyState = {}
        # 分片 -> 任务句柄：task.done() 即该分片已退出（完成/让位/失败返回），
        # 是"左侧分片还活着、能并入"的判据（与代理池无关，非池模式同样成立）
        self._swTasks: dict[HttpSubworker, asyncio.Task] = {}

        self.subworkers = self._loadRecord() if self.canUseRangeRequests else []
        isResuming = bool(self.subworkers)
        if not isResuming:
            self._deleteRecord()
            self.subworkers = self._buildSubworkers()

        try:
            async with FileWriter(self.outputPath) as writer:
                self._writer = writer
                if not isResuming and self.fileSize > 0:
                    try:
                        await writer.truncate(self.fileSize)
                    except Exception as e:
                        logger.opt(exception=e).error("{} 预分配文件大小失败", self.outputPath)

                while True:
                    self._isRangeConfirmed = False
                    supervisor = asyncio.create_task(self._supervise(writer))
                    try:
                        try:
                            self._taskGroup = TaskGroup()
                            async with self._taskGroup:
                                for subworker in list(self.subworkers):
                                    # 换新链接重试时已完成分片不再重跑；
                                    # 哨兵 end（未知大小/不支持 Range）无完成判据，不参与
                                    if (self.fileSize > 0
                                            and subworker.end not in (SpecialFileSize.NOT_SUPPORTED, SpecialFileSize.UNKNOWN)
                                            and subworker.position > subworker.end):
                                        continue
                                    self._spawnSubworker(subworker, writer)
                                if isResuming:
                                    for newSw in self._splitSlowest(self._poolAdjustedCount(self.subworkerCount - len(self.subworkers) + 1)):
                                        self._spawnSubworker(newSw, writer)
                        finally:
                            if not supervisor.done():
                                supervisor.cancel()
                            with suppress(CancelledError, OSError):
                                await supervisor

                        break
                    except CancelledError:
                        self.setStatus(TaskStatus.PAUSED)
                        raise
                    except ExceptionGroup as eg:
                        linkError = next((exc for exc in eg.exceptions
                                          if isinstance(exc, PermanentDownloadError)), None)
                        if linkError is not None:
                            if self.onLinkError is not None and await self.onLinkError(linkError.status):
                                self._effectiveUrl = self.url
                                continue  # 任务方已换新直链（如令牌过期），用新链接继续下载
                            raise TaskError("服务器返回了错误（{status}）", status=linkError.status) from eg
                        for exc in eg.exceptions:
                            if isinstance(exc, OSError) and exc.errno in FATAL_IO_ERRNO:
                                raise TaskError("磁盘空间不足") from eg
                            if isinstance(exc, TaskError):
                                raise exc from eg
                        if any(isinstance(e, RangeNotSupportedError) for e in eg.exceptions):
                            if isResuming:
                                # https://github.com/XiaoYouChR/Ghost-Downloader-3/issues/377
                                logger.warning("续传的范围对不上，重新下载 {}", self.outputPath)
                                isResuming = False
                            else:
                                logger.warning("服务器不支持范围请求，降级为单流下载 {}", self.outputPath)
                                self.canUseRangeRequests = False
                            self.subworkers = self._buildSubworkers()
                            await writer.truncate(0)
                            self._deleteRecord()
                            self._speedHistory.clear()
                            self._accelCheckTime = 0
                            continue
                        raise eg.exceptions[0] from eg

            shouldDeleteRecord = True
        except OSError as e:
            if e.errno in FATAL_IO_ERRNO:
                raise TaskError("磁盘空间不足") from e
            raise
        finally:
            self._writer = None
            if shouldDeleteRecord:
                self._deleteRecord()
                if cfg.shouldPreserveLastModified.value and self.lastModified:
                    try:
                        from email.utils import parsedate_to_datetime
                        mtime = parsedate_to_datetime(self.lastModified).timestamp()
                        os.utime(self.outputPath, (mtime, mtime))
                    except Exception as e:
                        logger.opt(exception=e).warning("设置文件修改时间失败 {}", self.outputPath)
