from __future__ import annotations

import random
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from loguru import logger
from wreq import Proxy

from app.config.cfg import cfg

# 监控参数：窗口时长、窗口最低流量、strike 阈值、池模式并发上限、标黑有效期
WINDOW_SECONDS = 60
MIN_WINDOW_BYTES = 10 * 1024
STRIKE_LIMIT = 2
MAX_POOL_SUBWORKERS = 100
# 标黑 30 分钟后自动恢复（站点侧 IP 标记多为临时性，过期出口值得再试）
BLACKLIST_EXPIRE_SECONDS = 30 * 60

INITIAL_REPUTATION = 100


def maskProxyUrl(url: str) -> str:
    """日志用：隐藏代理地址中的凭据。"""
    scheme, sep, rest = url.partition("://")
    if not sep:
        return url
    credentials, at, host = rest.partition("@")
    if not at:
        return url
    return f"{scheme}://***@{host}"


def maskRawLine(line: str) -> str:
    """日志用：隐藏 proxy.txt 原始行中的凭据（含 host:port:user:pass 简写）。"""
    s = line.strip()
    if "://" in s:
        return maskProxyUrl(s)
    parts = s.split(":")
    if len(parts) == 4:
        return f"{parts[0]}:{parts[1]}:***"
    if "@" in s:
        _, _, host = s.partition("@")
        return f"***@{host}"
    return s


def _withScheme(line: str) -> str | None:
    if "://" in line:
        return line
    parts = line.split(":")
    if len(parts) == 2:
        return f"http://{line}"
    if len(parts) == 4:
        return f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
    return None


def normalizeProxyLine(line: str) -> str | None:
    """把 proxy.txt 的一行归一化为 wreq 可用的代理 URL，无法解析返回 None。

    支持：
      http(s)://host:port、socks5(h)://host:port（均可带 user:pass@）
      host:port
      host:port:user:pass
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    url = _withScheme(line)
    if url is None:
        return None
    try:
        parsed = urlsplit(url)
        port = parsed.port  # 非法端口抛 ValueError
    except ValueError:
        return None
    if not parsed.hostname or port is None or not (0 < port <= 65535):
        return None
    try:
        Proxy.all(url)
    except Exception:
        return None
    return url


@dataclass(eq=False)  # 按身份比较：同 url 的代理在列表里是不同对象，须可哈希（排除集）
class ProxyEntry:
    url: str
    reputation: int = INITIAL_REPUTATION
    in_use: bool = False
    blacklisted: bool = False
    blacklistedAt: float | None = None  # 标黑时刻（单调钟）；满 BLACKLIST_EXPIRE_SECONDS 自动恢复
    proven: bool = False
    strikes: int = 0
    removed: bool = False


class ProxyPool:
    """应用级代理池：读取 proxy.txt（mtime 变化时热重载），按信誉抽取。

    状态只在内存：信誉同一进程内跨任务累积，应用重启后清零；
    标黑满 BLACKLIST_EXPIRE_SECONDS（30 分钟）自动恢复。
    单事件循环环境，无锁。
    """

    def __init__(self, path: Path):
        self.path = path
        self.entries: list[ProxyEntry] = []
        self._mtime: float | None = None
        self._reload()

    # ---------- 读取与热重载 ----------

    def reload_if_changed(self) -> None:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return
        if mtime != self._mtime:
            self._reload()

    def _reload(self) -> None:
        try:
            mtime = self.path.stat().st_mtime
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return  # 文件暂时读不到时保留旧列表
        urls: list[str] = []
        for line in lines:
            url = normalizeProxyLine(line)
            if url is None:
                if line.strip() and not line.lstrip().startswith("#"):
                    logger.warning("跳过无法解析的代理行: {}", maskRawLine(line))
                continue
            if url not in urls:
                urls.append(url)
        existing = {e.url: e for e in self.entries}
        newEntries = []
        for url in urls:
            entry = existing.get(url) or ProxyEntry(url=url)
            entry.removed = False
            newEntries.append(entry)
        urlSet = set(urls)
        # 文件里删掉的代理：不再参与抽取；占用中的让它用完再销毁
        kept = [e for e in self.entries if e.url not in urlSet]
        for entry in kept:
            entry.removed = True
        self.entries = newEntries + [e for e in kept if e.in_use]
        self._mtime = mtime
        logger.info("加载代理池: {} 个代理, 来源 {}", len(urls), self.path)

    # ---------- 抽取 ----------

    def total_count(self) -> int:
        return sum(1 for e in self.entries if not e.removed)

    def available_count(self) -> int:
        self.reload_if_changed()
        return sum(1 for e in self.entries if not e.in_use and not e.removed)

    def non_blacklisted_count(self) -> int:
        """可用代理数（未移除、未标黑，含占用中）：扇出目标段数的依据。"""
        return sum(1 for e in self.entries if not e.removed and not e.blacklisted)

    def _pick(self, exclude: frozenset[ProxyEntry], fallback: bool) -> ProxyEntry | None:
        """抽取：未标黑优先 → 信誉高优先 → 同分中本任务验证过的（proven）优先 → 同分随机。

        fallback=True：唯一空闲代理在排除集中时仍降级返回它（轮换语义，避免死锁）；
        fallback=False：排除集内不再抽取（探测顺延语义，试过的不重试）。
        """
        self.reload_if_changed()
        self.expireBlacks()
        free = [e for e in self.entries if not e.in_use and not e.removed and e not in exclude]
        if not free and fallback and exclude:
            free = [e for e in self.entries if not e.in_use and not e.removed]
        if not free:
            return None
        cands = [e for e in free if not e.blacklisted] or free
        best = max(e.reputation for e in cands)
        top = [e for e in cands if e.reputation == best]
        proven = [e for e in top if e.proven]
        entry = random.choice(proven or top)
        entry.in_use = True
        return entry

    def try_acquire(self, exclude: ProxyEntry | None = None) -> ProxyEntry | None:
        """非阻塞抽取；池中没有空闲代理时返回 None。

        exclude 是偏好不是禁止：唯一空闲即被排除项时仍返回它（轮换回收语义）。
        """
        return self._pick(frozenset({exclude}) if exclude is not None else frozenset(), fallback=True)

    def try_acquire_next(self, exclude: frozenset[ProxyEntry]) -> ProxyEntry | None:
        """探测顺延：抽取排除集中之外的空闲代理；没有新的空闲代理时返回 None。"""
        return self._pick(exclude, fallback=False)

    # ---------- 归还 ----------

    def release(self, entry: ProxyEntry, success: bool | None) -> None:
        """归还代理。success=True 完成（信誉+1、标 proven），False 抛弃（标黑、信誉-1），None 中立。"""
        entry.in_use = False
        if success is True:
            entry.reputation += 1
            entry.proven = True
        elif success is False:
            entry.reputation -= 1
            entry.blacklisted = True
            entry.blacklistedAt = time.monotonic()
            entry.strikes = 0
        if entry.removed:
            try:
                self.entries.remove(entry)
            except ValueError:
                pass
            return

    # ---------- strike ----------

    def noteStrike(self, entry: ProxyEntry) -> int:
        """记一次 strike，返回累计次数（达到 STRIKE_LIMIT 由调用方标黑）。"""
        entry.strikes += 1
        return entry.strikes

    def clearStrikes(self, entry: ProxyEntry) -> None:
        entry.strikes = 0

    # ---------- 标黑过期 ----------

    def expireBlacks(self) -> None:
        """标黑满 BLACKLIST_EXPIRE_SECONDS 的出口自动恢复（站点侧标记多为临时性）。

        只解除标黑与时间戳，信誉/proven 状态保持。抽取（_pick）前调用，惰性过期。
        """
        now = time.monotonic()
        for e in self.entries:
            if e.blacklisted and e.blacklistedAt is not None \
                    and now - e.blacklistedAt >= BLACKLIST_EXPIRE_SECONDS:
                e.blacklisted = False
                e.blacklistedAt = None

    # ---------- 按任务重置 ----------

    def reset_for_new_task(self) -> None:
        """新任务开始：清空黑名单、proven 与 strike（同一任务续传不重置）。"""
        self.reload_if_changed()
        for e in self.entries:
            e.blacklisted = False
            e.blacklistedAt = None
            e.proven = False
            e.strikes = 0


_proxyPool: ProxyPool | None = None


def getProxyPool() -> ProxyPool | None:
    """池开启时返回代理池（路径变化时重建）；关闭时丢弃并返回 None。"""
    global _proxyPool
    if not cfg.proxyPoolEnabled.value:
        _proxyPool = None
        return None
    path = Path(cfg.proxyPoolPath.value)
    if _proxyPool is None or _proxyPool.path != path:
        _proxyPool = ProxyPool(path)
    return _proxyPool
