"""代理池更新：从 v2rayN 库扇出本地端口 + 探测公网代理源，合并后覆盖池文件。

v2rayN 部分移植自 yifile 项目的 tmp_xray_pool/multi_down_gui 实现：
每个节点占用一个 127.0.0.1 的 mixed 端口（HTTP 与 SOCKS 同口），
由本模块自己启动的 xray 进程承载；进程与端口登记在 manifest，
节点集不变且进程存活时复用，不做重启。

本模块函数全部显式传参、无模块级状态；Qt 只出现在 ProxyPoolUpdater。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from loguru import logger
from PySide6.QtCore import QObject, Signal
from wreq import Proxy

from app.config.cfg import cfg

# 探测端点：轻量、无 CDN 拦截，返回出口 IP（顺带记录归属）
PROBE_TARGET = "https://api.ipify.org?format=json"
# curl 会因 NO_PROXY 让回环目标绕过 --proxy，探测必须强制走指定代理
PROBE_ENV_DROP = {"no_proxy", "http_proxy", "https_proxy"}
# 朴素 Chrome UA：部分代理按 UA 过滤，浏览器身份通过率最高
PROBE_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
PROBE_WORKERS = 16
# 扇出 xray 探活间隔：进程运行中死亡时 5 分钟内自愈重建池，避免下载对死端口 0 字节卡死
HEAL_CHECK_INTERVAL_SECONDS = 300

# v2rayN EConfigType（7.25.6 官方定义）：1 VMess / 3 Shadowsocks / 4 SOCKS / 5 VLESS / 6 Trojan /
# 7 Hysteria2 / 8 TUIC / 9 WireGuard / 10 HTTP / 11 Anytls / 12 Naive / 13 Outbound / 14 MASQUE /
# 101 PolicyGroup / 102 ProxyChain。节点是否导入由 v2rayN 实测（Delay>0）决定，
# 能否进扇出由 buildOutbound 可表达性决定（能力驱动），不设硬编码协议排除表
# xray 内置协议随 core 版本变化（26.x 把 hysteria2 更名 hysteria、新增 wireguard）：
# 启动失败时从日志定位不兼容节点，按协议或按节点排除后重建，排除记录持久化，
# 保证跨次刷新节点集稳定可复用
PROTOCOL_CT = {"vmess": 1, "shadowsocks": 3, "socks": 4, "vless": 5, "trojan": 6,
               "hysteria2": 7, "hysteria": 7}
MAX_REBUILD_TRIES = 32

# ProfileItem 需要的列及缺省值；新库缺列时按 NULL 处理而非整体失败
PROFILE_FIELDS = (
    ("ConfigType", 0), ("Address", ""), ("Port", 0), ("Username", ""), ("Password", ""),
    ("Network", ""), ("Security", ""), ("StreamSecurity", ""), ("Sni", ""), ("Alpn", ""),
    ("Flow", ""), ("Fingerprint", ""), ("PublicKey", ""), ("ShortId", ""),
    ("SpiderX", ""), ("Mldsa65Verify", ""), ("RequestHost", ""), ("Path", ""),
    ("AllowInsecure", 0), ("ProtoExtra", ""), ("Remarks", ""),
)


@dataclass
class V2raynNode:
    indexId: int
    ct: int
    addr: str
    port: int
    delay: float = 0
    username: str = ""
    password: str = ""
    network: str = "raw"
    security: str = ""
    streamSecurity: str = ""
    sni: str = ""
    alpn: str = ""
    flow: str = ""
    fingerprint: str = "chrome"
    publicKey: str = ""
    shortId: str = ""
    spiderX: str = ""
    mldsa65Verify: str = ""
    requestHost: str = ""
    path: str = ""
    allowInsecure: bool = False
    protoExtra: dict = field(default_factory=dict)
    remarks: str = ""

    @property
    def isSupported(self) -> bool:
        """能否进扇出：v2rayN 实测通过（delay>0，严格模式）+ buildOutbound 可表达
        + VLESS 必须带加密（xray 26+ 拒绝无加密 VLESS，单个此类节点即整份配置启动失败）。

        协议支持与否由 buildOutbound 可表达性决定（能力驱动）：core 更名/新增协议
        （如 hysteria2→hysteria、wireguard）只改 buildOutbound，不另维护排除表。
        """
        if self.delay <= 0:
            return False
        if self.ct == 5 and not self.vlessEncrypted:
            return False
        return buildOutbound(self) is not None

    @property
    def vlessEncrypted(self) -> bool:
        """VLESS 是否带 TLS 或 Reality（与 streamSettings 实际挂加密层的条件一致）。"""
        sec = (self.security or self.streamSecurity or "").lower()
        return bool(self.publicKey or self.sni or sec in ("tls", "xtls"))


@dataclass
class XrayMember:
    node: V2raynNode
    label: str
    localPort: int


@dataclass
class XrayManifest:
    pid: int
    nodeIds: list[int]
    ports: list[int]


@dataclass(frozen=True)
class RefreshResult:
    localTotal: int
    localAlive: int
    publicTotal: int
    publicAlive: int
    elapsed: float
    reusedXray: bool
    isPoolSaved: bool
    warnings: tuple[str, ...]


# ============================================================ 节点读取

def loadV2raynNodes(dbFile: Path, workDir: Path) -> list[V2raynNode]:
    """读 v2rayN 节点库，返回全部节点及其实测状态（delay 语义：>0 实测通过 / 0 未测 / <0 测失败）。

    v2rayN 运行时会持有库文件锁，先复制到数据目录的只读快照再打开
    （不写 %TEMP%：整 app 零 AppData/临时目录写入）。
    实测延迟 Delay 在 ProfileExItem 表，按 IndexId 左连接取。
    """
    workDir.mkdir(parents=True, exist_ok=True)
    snapshot = workDir / f"ndb_ro_{int(time.time() * 1000)}.db"
    shutil.copy2(dbFile, snapshot)
    for ext in ("-wal", "-shm"):
        if dbFile.parent.joinpath(dbFile.name + ext).is_file():
            shutil.copy2(dbFile.parent / (dbFile.name + ext), workDir / (snapshot.name + ext))
    connection = sqlite3.connect(f"file:{snapshot}?mode=ro", uri=True)
    try:
        available = {row[1] for row in connection.execute("PRAGMA table_info(ProfileItem)")}
        select = ["p.IndexId"]
        for column, _ in PROFILE_FIELDS:
            select.append(f"p.{column}" if column in available else "NULL")
        hasEx = "ProfileExItem" in {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if hasEx:
            delayExpr, join = "COALESCE(e.Delay, 0)", \
                "LEFT JOIN ProfileExItem e ON e.IndexId = p.IndexId"
        else:
            delayExpr, join = "0", ""
        rows = connection.execute(
            f"SELECT {', '.join(select)}, {delayExpr} FROM ProfileItem p {join} "
            f"ORDER BY p.IndexId").fetchall()
    finally:
        connection.close()
        for suffix in ("", "-wal", "-shm"):
            with suppress(OSError):
                (workDir / (snapshot.name + suffix)).unlink()

    nodes = []
    for row in rows:
        indexId, *values = row
        data = dict(zip(("ct", "addr", "port", "username", "password", "network", "security",
                         "streamSecurity", "sni", "alpn", "flow", "fingerprint", "publicKey",
                         "shortId", "spiderX", "mldsa65Verify", "requestHost", "path",
                         "allowInsecure", "protoExtra", "remarks", "delay"), values))
        try:
            data["ct"] = int(data["ct"] or 0)
        except (TypeError, ValueError):
            data["ct"] = 0
        try:
            data["port"] = int(data["port"] or 0)
        except (TypeError, ValueError):
            data["port"] = 0
        try:
            data["delay"] = float(data["delay"] or 0)
        except (TypeError, ValueError):
            data["delay"] = 0.0
        try:
            extra = json.loads(data["protoExtra"] or "{}")
        except (ValueError, TypeError):
            extra = {}
        if not isinstance(extra, dict):
            extra = {}
        data["protoExtra"] = extra
        data["allowInsecure"] = bool(data["allowInsecure"])
        nodes.append(V2raynNode(indexId=int(indexId), **data))
    return nodes


# ============================================================ 节点连通预探测

# 探测结果缓存有效期：heal 重建（5 分钟一次）不重复全量拨号；超过则重新探测
REACH_CACHE_TTL = 30 * 60


def _reachCacheFile(xrayDir: Path) -> Path:
    return xrayDir / "node_reach_cache.json"


def loadReachCache(xrayDir: Path) -> dict[str, float]:
    """读节点连通缓存：{"地址:端口": 最近探测成功时刻}，只保留 TTL 内的记录。"""
    try:
        data = json.loads(_reachCacheFile(xrayDir).read_text(encoding="utf-8"))
        now = time.time()
        return {k: float(v) for k, v in data.items() if now - float(v) < REACH_CACHE_TTL}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def saveReachCache(xrayDir: Path, cache: dict[str, float]) -> None:
    saveTextAtomically(_reachCacheFile(xrayDir), json.dumps(dict(sorted(cache.items()))))


def probeNodesReachable(nodes: list[V2raynNode], xrayDir: Path,
                        timeout: float = 4.0, workers: int = 128) -> list[V2raynNode]:
    """并行真连接探测：只保留服务器端口 TCP 可达的节点，保持原顺序。

    订阅库常积压大量已失效节点（实测 3839 个支持节点中 3814 个不可达）；
    全部建扇出端口会让每次刷新把几十分钟浪费在死端口探测上。
    同一服务器（地址:端口）只探测一次，多节点共享结果；
    结果按 REACH_CACHE_TTL 缓存落盘，heal 快速重建时不重复全量拨号。
    """
    if not nodes:
        return []
    byServer: dict[str, tuple[str, int]] = {}
    for n in nodes:
        if n.addr and n.port:
            byServer.setdefault(f"{n.addr}:{n.port}", (n.addr, n.port))
    cache = loadReachCache(xrayDir)
    toCheck = [key for key in byServer if key not in cache]
    if toCheck:
        def check(key: str) -> tuple[str, bool]:
            addr, port = byServer[key]
            try:
                socket.create_connection((addr, port), timeout).close()
                return key, True
            except OSError:
                return key, False
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for key, ok in ex.map(check, toCheck):
                if ok:
                    cache[key] = time.time()
        # 负结果不缓存：节点恢复上线后下一轮探测立即可用
        saveReachCache(xrayDir, cache)
    return [n for n in nodes
            if n.addr and n.port and f"{n.addr}:{n.port}" in cache]


# ============================================================ xray 配置

def streamSettings(node: V2raynNode) -> dict:
    net = (node.network or "raw").lower()
    settings = {"network": net}
    sec = (node.security or node.streamSecurity or "").lower()
    if node.publicKey:
        settings["security"] = "reality"
        settings["realitySettings"] = {
            "serverName": node.sni,
            "fingerprint": node.fingerprint or "chrome",
            "show": False,
            "publicKey": node.publicKey,
            "shortId": node.shortId,
            "spiderX": node.spiderX,
            "mldsa65Verify": node.mldsa65Verify,
        }
    elif sec in ("tls", "xtls") or node.sni:
        settings["security"] = "tls"
        # xray 26+ 已移除 allowInsecure 字段：带上（哪怕为 false）即整份配置启动失败，
        # 故不再输出；证书校验不过的节点会探活失败被自动排除，不再致命
        tls = {"serverName": node.sni,
               "fingerprint": node.fingerprint or "chrome"}
        alpn = (node.alpn or "").strip()
        if alpn:
            tls["alpn"] = [a.strip() for a in alpn.replace("，", ",").split(",") if a.strip()]
        settings["tlsSettings"] = tls
    if net == "ws":
        ws = {"path": node.path or "/"}
        if node.requestHost:
            ws["headers"] = {"Host": node.requestHost}
        settings["wsSettings"] = ws
    elif net == "xhttp":
        xhttp = {"path": node.path or "/", "xpadding": False}
        if node.requestHost:
            xhttp["host"] = [node.requestHost]
        settings["xhttpSettings"] = xhttp
    elif net == "httpupgrade":
        hu = {"path": node.path or "/"}
        if node.requestHost:
            hu["host"] = node.requestHost
        settings["httpupgradeSettings"] = hu
    return settings


def buildOutbound(node: V2raynNode) -> dict | None:
    """按节点协议生成 xray outbound；不支持的协议返回 None。"""
    ct, addr, port = node.ct, node.addr, node.port
    if ct == 5:  # vless
        s = {"address": addr, "port": port, "id": node.password, "encryption": "none"}
        flow = node.flow
        # 实战: DB Flow 常为空但 raw/reality 节点需 vision
        if not flow and (node.network or "raw") == "raw" and node.publicKey:
            flow = "xtls-rprx-vision"
        if flow:
            s["flow"] = flow
        return {"tag": "out", "protocol": "vless", "settings": s,
                "streamSettings": streamSettings(node),
                "mux": {"enabled": False, "concurrency": -1}}
    if ct == 6:  # trojan
        tnode = V2raynNode(**{**node.__dict__, "security": "tls"})
        return {"tag": "out", "protocol": "trojan",
                "settings": {"servers": [{"address": addr, "port": port,
                                          "password": node.password}]},
                "streamSettings": streamSettings(tnode)}
    if ct == 1:  # vmess
        return {"tag": "out", "protocol": "vmess",
                "settings": {"vnext": [{"address": addr, "port": port,
                                        "users": [{"id": node.password, "security": "auto"}]}]},
                "streamSettings": streamSettings(node),
                "mux": {"enabled": False, "concurrency": -1}}
    if ct == 3:  # shadowsocks
        method = node.protoExtra.get("SsMethod") or "aes-256-gcm"
        return {"tag": "out", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": addr, "port": port,
                                          "method": method, "password": node.password}]}}
    if ct == 7:  # hysteria2：26.x core 把协议更名为 "hysteria"（旧名被拒 unknown config id），
        # 且 settings 与 hysteriaSettings 都要求 version=2（xray 26.11.9 实测 convert pb 校验通过）
        stream = streamSettings(node)
        # hysteria 自带 QUIC+TLS：无 ws/xhttp/httpupgrade 等传输分支，network 字段同样无效
        stream.pop("network", None)
        for key in ("wsSettings", "xhttpSettings", "httpupgradeSettings"):
            stream.pop(key, None)
        hy = {"version": 2, "auth": node.password}
        masqUrl = (node.protoExtra or {}).get("MasqUrl") or ""
        if masqUrl:
            hy["masquerade"] = {"type": "url", "url": masqUrl}
        stream["hysteriaSettings"] = hy
        if "security" not in stream:
            stream["security"] = "tls"
        return {"tag": "out", "protocol": "hysteria",
                "settings": {"version": 2, "address": addr, "port": port},
                "streamSettings": stream}
    if ct == 4:  # socks5
        server = {"address": addr, "port": port}
        if node.username:
            server["users"] = [{"user": node.username, "password": node.password}]
        return {"tag": "out", "protocol": "socks", "settings": {"servers": [server]}}
    return None


def buildXrayConfig(members: list[XrayMember]) -> tuple[dict | None, str | None]:
    """多 inbound + 多 outbound + 逐端口 routing。返回 (配置, 错误)。"""
    config = {"log": {"loglevel": "warning"},
              "inbounds": [], "outbounds": [],
              "routing": {"domainStrategy": "AsIs", "rules": []}}
    for i, member in enumerate(members):
        config["inbounds"].append(
            {"tag": f"in{i}", "port": member.localPort,
             "listen": "127.0.0.1", "protocol": "mixed",
             "settings": {"auth": "noauth", "udp": True}})
        outbound = buildOutbound(member.node)
        if outbound is None:
            return None, f"节点 {member.label} 协议不支持(CT={member.node.ct})"
        outbound["tag"] = f"out{i}"
        config["outbounds"].append(outbound)
        config["routing"]["rules"].append(
            {"type": "field", "inboundTag": f"in{i}", "outboundTag": f"out{i}"})
    config["outbounds"].append({"tag": "direct", "protocol": "freedom"})
    config["outbounds"].append({"tag": "block", "protocol": "blackhole"})
    return config, None


# ============================================================ 端口

def isPortFree(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def allocatePorts(base: int, count: int) -> list[int] | None:
    """从 base 起为每个节点分一个空闲端口，被占则向后滑动。端口耗尽返回 None。"""
    ports = []
    candidate = base
    for _ in range(count):
        while not isPortFree(candidate):
            candidate += 1
            if candidate > 65535:
                return None
        ports.append(candidate)
        candidate += 1
    return ports


def isPortListening(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), 0.3).close()
        return True
    except OSError:
        return False


def waitPorts(ports: list[int], timeout: float) -> list[int]:
    """超时内开始监听的端口列表。"""
    deadline = time.time() + timeout
    waiting = set(ports)
    while waiting and time.time() < deadline:
        for port in list(waiting):
            if isPortListening(port):
                waiting.discard(port)
        if waiting:
            time.sleep(0.2)
    return [p for p in ports if p not in waiting]


# ============================================================ 探测

def proxyCurlArgs(proxyUrl: str) -> list[str]:
    """代理 URL 对应的 curl 参数；不支持的 scheme 返回空列表。"""
    parsed = urlsplit(proxyUrl)
    scheme = parsed.scheme.lower()
    if not parsed.hostname or not parsed.port:
        return []
    addr = f"{parsed.hostname}:{parsed.port}"
    if scheme in ("http", "https"):
        return ["--proxy", proxyUrl]
    if scheme in ("socks5", "socks5h"):
        return ["--socks5-hostname", addr]
    if scheme in ("socks4", "socks4a"):
        return ["--socks4a", addr]
    return []


def parseProbeOutput(raw: bytes) -> tuple[bool, str | None]:
    """解析 curl 探测输出（正文 + 换行 + 状态码）。2xx 算活，正文是 ipify JSON 时取出口 IP。"""
    lines = (raw or b"").decode("utf-8", "replace").strip().splitlines()
    if not lines or not lines[-1].strip().startswith("2"):
        return False, None
    body = "\n".join(lines[:-1]).strip()
    if body.startswith('"'):
        with suppress(ValueError):
            ip = json.loads(body)
            if isinstance(ip, str) and ip.count(".") == 3:
                return True, ip
    elif body.startswith("{"):
        with suppress(ValueError):
            data = json.loads(body)
            ip = data.get("ip") if isinstance(data, dict) else None
            if isinstance(ip, str) and ip.count(".") == 3:
                return True, ip
    return True, None


def probeProxy(proxyUrl: str, timeout: float, target: str = PROBE_TARGET) -> tuple[bool, str | None]:
    """经代理请求探测端点：返回 (是否可用, 出口 IP)。"""
    args = proxyCurlArgs(proxyUrl)
    if not args:
        return False, None
    curl = shutil.which("curl")
    if curl is None:
        # 无 curl 时退化为 TCP 探活：端口在听就算活，出口 IP 未知
        parsed = urlsplit(proxyUrl)
        if not parsed.hostname or not parsed.port:
            return False, None
        try:
            socket.create_connection((parsed.hostname, parsed.port), 3).close()
            return True, None
        except OSError:
            return False, None
    command = [curl, "-s", "-A", PROBE_UA, "-w", "\n%{http_code}",
               "--connect-timeout", "5", "--max-time", str(timeout)]
    if os.name == "nt":
        # Windows 证书吊销检查在无外网时挂起
        command.append("--ssl-no-revoke")
    command += args + [target]
    env = {k: v for k, v in os.environ.items() if k.lower() not in PROBE_ENV_DROP}
    try:
        r = subprocess.run(command, capture_output=True, timeout=timeout + 10, env=env)
    except (OSError, subprocess.SubprocessError):
        return False, None
    return parseProbeOutput(r.stdout)


def probeAll(urls: list[str], timeout: float, target: str = PROBE_TARGET) -> list[tuple[str, bool, str | None]]:
    """并发探测，按输入顺序返回 (url, 是否可用, 出口 IP)。"""
    results: dict[str, tuple[bool, str | None]] = {}
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as executor:
        futures = {executor.submit(probeProxy, url, timeout, target): url for url in urls}
        for future in as_completed(futures):
            url = futures[future]
            with suppress(Exception):
                results[url] = future.result()
            results.setdefault(url, (False, None))
    return [(url, *results[url]) for url in urls]


# ============================================================ xray 进程

def startXray(command: list[str], logFile: Path,
              readyPort: int = 0, readyTimeout: float = 20.0) -> int | None:
    """启动 xray 进程（隐藏窗口，日志追加到文件）；返回 pid，启动失败返回 None。

    readyPort > 0 时以端口真正开始监听为启动成功：core 加载数千 outbound 的扇出
    配置需要数百毫秒以上，期间可能随时拒收配置退出进程（实测 3844 节点配置在
    启动后约 0.6s 被拒），固定睡 0.5 秒再探活会漏判这种"晚死"，把死 pid 写进
    manifest，扇出整体瘫痪直到运行期探活兜底。
    进程先退出或超时端口仍未监听时杀掉进程并返回 None，由调用方解析日志重建。
    """
    logFile.parent.mkdir(parents=True, exist_ok=True)
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    try:
        with open(logFile, "ab") as log:
            process = subprocess.Popen(
                command, cwd=str(Path(command[0]).parent),
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                creationflags=flags)
    except (OSError, ValueError):
        return None
    if readyPort <= 0:
        time.sleep(0.5)
        return process.pid if process.poll() is None else None
    deadline = time.time() + readyTimeout
    while True:
        if process.poll() is not None:
            return None
        if isPortListening(readyPort):
            return process.pid
        if time.time() >= deadline:
            logger.warning("扇出 xray {:.0f}s 内未监听端口 {}，终止进程", readyTimeout, readyPort)
            stopXray(process.pid)
            with suppress(Exception):
                process.wait(5)
            return None
        time.sleep(0.25)


def _runSystemText(args: list[str], timeout: float) -> str:
    """运行系统工具并宽容解码 stdout，返回文本；失败返回空串。

    netstat/tasklist/powershell 按系统代码页输出（中文 Windows 为 GBK），而本进程
    可能运行在 UTF-8 模式（PYTHONUTF8=1、Python 3.15+ 默认）：subprocess 的 text=True
    按进程编码解码，遇到 GBK 字节会在 reader 线程抛 UnicodeDecodeError 并丢失整份
    输出（实测致清扫端口表为空、孤儿 xray 清扫静默失效）。按字节读取再宽容解码：
    解析只依赖 ASCII token（端口/PID/状态/路径指纹），非 ASCII 表头行乱码无影响。
    """
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout.decode("utf-8", errors="replace")


def isXrayAlive(pid: int) -> bool:
    """探测指定 pid 是否存活。任何异常（含 tasklist 偶发 stdout 为空）都按"不存活"处理：
    本函数只是探活，抛异常会中断调用方的扇出重建（实测曾致 xray 挂掉后池更新静默失败）。"""
    if pid <= 0:
        return False
    if os.name == "nt":
        output = _runSystemText(["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"], 8)
        for line in output.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 2 and parts[1].strip('"') == str(pid):
                return True
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def stopXray(pid: int) -> None:
    """只杀指定 pid 的进程树；绝不用进程名批量杀，避免误伤 v2rayN 自己的 core。"""
    if os.name == "nt":
        with suppress(OSError, subprocess.SubprocessError):
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                           capture_output=True, timeout=8)
    else:
        import signal
        with suppress(OSError):
            os.kill(pid, signal.SIGKILL)


def loadManifest(manifestFile: Path) -> XrayManifest | None:
    try:
        data = json.loads(manifestFile.read_text(encoding="utf-8"))
        return XrayManifest(pid=int(data["pid"]),
                            nodeIds=[int(x) for x in data["nodeIds"]],
                            ports=[int(x) for x in data["ports"]])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def saveTextAtomically(file: Path, text: str) -> None:
    """同目录临时文件 + rename：池的热加载与读取方不会看到半截内容。"""
    file.parent.mkdir(parents=True, exist_ok=True)
    tmp = file.with_name(f"{file.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, file)


def loadDropped(file: Path) -> tuple[set[int], set[int]]:
    """读持久化的 core 不兼容记录：(排除的协议 ct 集合, 排除的节点 indexId 集合)。"""
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
        return ({int(x) for x in data.get("cts", [])},
                {int(x) for x in data.get("nodeIds", [])})
    except (OSError, ValueError, TypeError, AttributeError):
        return set(), set()


def saveDropped(file: Path, cts: set[int], nodeIds: set[int]) -> None:
    saveTextAtomically(file, json.dumps({"cts": sorted(cts), "nodeIds": sorted(nodeIds)}))


def parseFatalNode(logFile: Path) -> tuple[int | None, int | None]:
    """从 xray 日志最后一次启动失败行提取不兼容节点，返回 (协议 ct, 成员序号)。

    core 不支持整个协议（unknown config id）返回 ct；单个节点配置被新 core 拒收
    （如 TLS 字段被移除）按报错中的 outbound tag 返回成员序号。
    只看最后一条 "Failed to start" 行，避免误读早前运行留下的陈旧报错；无法定位返回 (None, None)。
    """
    try:
        with open(logFile, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 65536))
            tail = f.read().decode("utf-8", errors="replace")
    except OSError:
        return None, None
    failure = None
    for line in tail.splitlines():
        if "Failed to start:" in line:
            failure = line
    if failure is None:
        return None, None
    m = re.search(r"unknown config id: (\w+)", failure)
    if m:
        return PROTOCOL_CT.get(m.group(1)), None
    m = re.search(r"with tag out(\d+)", failure)
    if m:
        return None, int(m.group(1))
    return None, None


def _listeningPids() -> dict[int, set[int]]:
    """netstat -ano 解析：本地端口 -> 正在 LISTENING 的 pid 集合（仅 Windows）。"""
    result: dict[int, set[int]] = {}
    for line in _runSystemText(["netstat", "-ano"], 10).splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[3] != "LISTENING":
            continue
        local = parts[1]
        if ":" not in local:
            continue
        try:
            port = int(local.rsplit(":", 1)[1])
            pid = int(parts[4])
        except ValueError:
            continue
        result.setdefault(port, set()).add(pid)
    return result


def _xrayCmdLines() -> dict[int, str]:
    """全部 xray.exe 进程：pid -> 命令行（读不到时为空串，调用方按"非我方"处理）。"""
    command = ["powershell", "-NoProfile", "-Command",
               "Get-CimInstance Win32_Process -Filter \"Name='xray.exe'\" | "
               "ForEach-Object { \"$($_.ProcessId)|$($_.CommandLine)\" }"]
    result: dict[int, str] = {}
    for line in _runSystemText(command, 20).splitlines():
        pidStr, _, cmd = line.partition("|")
        with suppress(ValueError):
            result[int(pidStr)] = cmd
    return result


def sweepOrphanFanout(portBase: int, window: int = 1024,
                      listening: dict[int, set[int]] | None = None,
                      xrayCmdLines: dict[int, str] | None = None,
                      kill=None) -> int:
    """重建扇出前清扫孤儿扇出 xray：app 被强杀/数据目录迁移后，旧扇出 pid 不在
    manifest 里，会一直占着端口区间，直到 allocatePorts 耗尽端口。

    只杀命令行同时含扇出配置路径指纹（proxy_pool_xray + xray_pool.json）的 xray：
    绝不按进程名批量杀，命令行读不到（提升权限的用户进程）或不含指纹的
    （v2rayN 自带 xray、用户脚本）一律不碰。返回实际杀掉的进程数。
    参数可注入（测试用）；非 Windows 无 netstat 语义，直接返回 0。
    """
    if os.name != "nt":
        return 0
    if listening is None:
        listening = _listeningPids()
    if xrayCmdLines is None:
        xrayCmdLines = _xrayCmdLines()
    if kill is None:
        kill = stopXray
    if not xrayCmdLines:
        return 0
    pids: set[int] = set()
    for port in range(portBase, min(portBase + window, 65536)):
        pids.update(listening.get(port, ()))
    killed = 0
    for pid in pids:
        cmd = xrayCmdLines.get(pid, "")
        if "proxy_pool_xray" in cmd and "xray_pool.json" in cmd:
            logger.warning("清扫孤儿扇出 xray (pid={})", pid)
            kill(pid)
            killed += 1
    return killed


def teardownFanout(xrayDir: Path, portBase: int,
                   isAlive=None, kill=None, sweep=None) -> int:
    """本轮刷新未建立本地扇出时拆解旧扇出，防止旧进程一直占端口区间与上游连接
    （v2rayN 库节点集变化后已无可导入节点等）。先停 manifest 记录的 pid 并删
    manifest，再按命令行指纹清扫不在 manifest 里的扇出孤儿（强杀/迁移遗留）。
    只碰命令行含扇出配置指纹（proxy_pool_xray + xray_pool.json）的 xray；
    v2rayN 自带 core、提权进程一律不碰。返回停掉的进程数。参数可注入（测试用）。
    """
    if isAlive is None:
        isAlive = isXrayAlive
    if kill is None:
        kill = stopXray
    if sweep is None:
        sweep = sweepOrphanFanout
    killed = 0
    manifestFile = xrayDir / "manifest.json"
    manifest = loadManifest(manifestFile)
    if manifest is not None:
        if isAlive(manifest.pid):
            logger.info("停止旧扇出 xray (pid={})", manifest.pid)
            kill(manifest.pid)
            killed += 1
        with suppress(OSError):
            manifestFile.unlink()
    killed += sweep(portBase, kill=kill)
    return killed


def ensureXray(nodes: list[V2raynNode], xrayExe: Path, xrayDir: Path, portBase: int,
               start=None, portWait: float = 20.0) -> tuple[list[XrayMember], bool] | None:
    """确保扇出 xray 在跑且与节点集匹配；返回 (成员列表, 是否复用)。启动失败返回 None。

    节点集不变且进程存活时复用端口不重启；否则杀掉自己启动的旧进程再重建。
    start 注入自定义启动器（测试用）；默认用 xray 二进制并等待首个扇出端口
    真正开始监听（portWait 秒内），防止把尚未确认存活的 pid 写进 manifest。
    core 不兼容的节点（排除记录 dropped_nodes.json）在复用判定之前剔除，
    使节点集跨次刷新稳定、进程可复用。
    """
    droppedFile = xrayDir / "dropped_nodes.json"
    droppedCts, droppedIds = loadDropped(droppedFile)
    remaining = [n for n in nodes if n.ct not in droppedCts and n.indexId not in droppedIds]
    if not remaining:
        logger.error("全部节点被 core 不兼容排除，无扇出")
        return None
    nodeIds = [n.indexId for n in remaining]
    manifestFile = xrayDir / "manifest.json"
    configFile = xrayDir / "xray_pool.json"
    manifest = loadManifest(manifestFile)
    if manifest is not None:
        if manifest.nodeIds == nodeIds and isXrayAlive(manifest.pid):
            members = [XrayMember(node=n, label=n.remarks or f"{n.addr}:{n.port}", localPort=p)
                       for n, p in zip(remaining, manifest.ports)]
            return members, True
        if isXrayAlive(manifest.pid):
            stopXray(manifest.pid)
            time.sleep(0.5)
        with suppress(OSError):
            manifestFile.unlink()
    # 强杀/数据目录迁移遗留的旧扇出不在 manifest 里，仍占着端口区间：
    # 按命令行指纹清扫（复用判定在此之前，正在复用的活扇出不会被误杀）
    sweepOrphanFanout(portBase)
    realStart = start is None
    for _ in range(MAX_REBUILD_TRIES):
        ports = allocatePorts(portBase, len(remaining))
        if ports is None:
            logger.error("扇出端口分配失败：{} 起没有足够空闲端口", portBase)
            return None
        members = [XrayMember(node=n, label=n.remarks or f"{n.addr}:{n.port}", localPort=p)
                   for n, p in zip(remaining, ports)]
        config, error = buildXrayConfig(members)
        if config is None:
            logger.error("生成 xray 配置失败: {}", error)
            return None
        xrayDir.mkdir(parents=True, exist_ok=True)
        saveTextAtomically(configFile, json.dumps(config, indent=1, ensure_ascii=False))
        if realStart:
            pid = startXray([str(xrayExe), "run", "-c", str(configFile)],
                            xrayDir / "xray_pool.log",
                            readyPort=ports[0], readyTimeout=portWait)
        else:
            pid = start(configFile)
        if pid is not None:
            saveTextAtomically(manifestFile, json.dumps(
                {"pid": pid, "nodeIds": [n.indexId for n in remaining],
                 "ports": [m.localPort for m in members]}, indent=1))
            return members, False
        ct, memberIdx = parseFatalNode(xrayDir / "xray_pool.log")
        if ct is None and memberIdx is None:
            logger.error("xray 启动失败，日志见 {}", xrayDir / "xray_pool.log")
            return None
        if ct is not None:
            droppedCts.add(ct)
            count = sum(1 for n in remaining if n.ct == ct)
            remaining = [n for n in remaining if n.ct != ct]
            logger.warning("xray core 不支持协议 CT={}，排除 {} 个节点后重建扇出", ct, count)
        elif 0 <= memberIdx < len(remaining):
            bad = remaining[memberIdx]
            droppedIds.add(bad.indexId)
            remaining = [n for n in remaining if n.indexId != bad.indexId]
            logger.warning("xray 拒绝节点 {} 配置（成员 out{}），排除后重建扇出",
                           bad.remarks or f"{bad.addr}:{bad.port}", memberIdx)
        else:
            logger.error("xray 启动失败且无法定位问题节点，日志见 {}", xrayDir / "xray_pool.log")
            return None
        saveDropped(droppedFile, droppedCts, droppedIds)
        if not remaining:
            logger.error("全部节点被 core 不兼容排除，无扇出")
            return None
    logger.error("xray 重建 {} 次后仍启动失败，日志见 {}", MAX_REBUILD_TRIES, xrayDir / "xray_pool.log")
    return None


def saveExitIps(xrayDir: Path, ips: dict[int, str]) -> None:
    """端口 -> 出口 IP 落盘，方便日后查 IP 归属。"""
    if not ips:
        return
    saveTextAtomically(xrayDir / "exit_ips.json", json.dumps(dict(sorted(ips.items())), indent=1))


# ============================================================ 池文件

def withScheme(line: str) -> str | None:
    if "://" in line:
        return line
    parts = line.split(":")
    if len(parts) == 2:
        return f"http://{line}"
    if len(parts) == 4:
        return f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
    return None


def parseProxyLine(line: str) -> str | None:
    """代理文件一行 -> 归一化代理 URL，规则与池加载一致；无法解析返回 None。"""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    url = withScheme(line)
    if url is None:
        return None
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if not parsed.hostname or port is None or not 0 < port <= 65535:
        return None
    try:
        Proxy.all(url)
    except Exception:
        return None
    return url


def savePoolFile(poolFile: Path, localLines: list[str], publicLines: list[str]) -> None:
    header = [
        "# Ghost-Downloader 代理池（自动生成，请勿手动编辑）",
        f"# 更新时间: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"# 本地扇出: {len(localLines)} | 公网源: {len(publicLines)}",
    ]
    saveTextAtomically(poolFile, "\n".join(header + localLines + publicLines) + "\n")


# ============================================================ 刷新

def _describeUnbuildable(items: list[V2raynNode]) -> str:
    """无法进扇出的节点按 CT 计数摘要（如 "CT=8×2"），用于跳过告警。"""
    byCt: dict[int, int] = {}
    for n in items:
        byCt[n.ct] = byCt.get(n.ct, 0) + 1
    return ", ".join(f"CT={ct}×{count}" for ct, count in sorted(byCt.items()))


def refreshPool(v2raynDir: Path, publicSourceFile: Path, poolFile: Path, xrayDir: Path,
                portBase: int, probeTarget: str = PROBE_TARGET,
                localTimeout: float = 8.0, publicTimeout: float = 6.0,
                portWait: float = 15.0,
                preProbe: bool = False, reverifyPublic: bool = False) -> RefreshResult:
    """刷新代理池：v2rayN 节点扇出本地端口 + 公网源并入，合并后覆盖池文件。

    节点导入判据是 v2rayN 实测（Delay>0，严格模式：库中无实测节点则一个不导入）；
    preProbe 开启时对节点服务器端口再做真连接预探测（默认关，信任 v2rayN 实测）；
    reverifyPublic 开启时对公网源逐一 ipify 再验证（默认关，源文件原样并入）。
    两个来源都探不到可用代理时保留旧池文件，防止误清空。
    本轮无法建立本地扇出（无可导入节点/预探测全不可达/xray 重建失败）时拆解旧扇出：
    停 manifest 进程、删 manifest、按指纹清扫孤儿，防止旧扇出永久占端口与上游。
    库读取失败按瞬时故障，不动现有扇出。
    """
    startedAt = time.monotonic()
    warnings: list[str] = []
    localLines: list[str] = []
    localTotal = 0
    reusedXray = False
    fanoutSkipped = False

    dbFile = v2raynDir / "guiConfigs" / "guiNDB.db"
    xrayExe = v2raynDir / "bin" / "xray" / "xray.exe"
    if not v2raynDir.is_dir():
        warnings.append("v2rayN 目录不存在，跳过本地扇出")
    elif not dbFile.is_file():
        warnings.append("v2rayN 库 guiNDB.db 缺失，跳过本地扇出")
    elif not xrayExe.is_file():
        warnings.append("xray.exe 缺失，跳过本地扇出")
    else:
        dbReadFailed = False
        try:
            allNodes = loadV2raynNodes(dbFile, xrayDir)
        except (OSError, sqlite3.Error) as e:
            allNodes = []
            dbReadFailed = True
            warnings.append(f"读取 v2rayN 库失败: {e}")
        nodes = [n for n in allNodes if n.isSupported]
        untested = sum(1 for n in allNodes if n.delay <= 0)
        unbuildable = [n for n in allNodes if n.delay > 0 and not n.isSupported]
        if nodes:
            if unbuildable:
                warnings.append("扇出无法表达 " + _describeUnbuildable(unbuildable) + "，相关节点已跳过")
            # 预探测（可选）：订阅库常积压大量失效节点（实测 3839 个支持节点中 3814 个
            # 不可达），开启时只为真可达节点建扇出端口；关闭时直接信任 v2rayN 实测延迟
            reachable = probeNodesReachable(nodes, xrayDir) if preProbe else nodes
            ensured = None
            if not reachable:
                warnings.append("节点连通预探测：无服务器可达，跳过本地扇出")
                fanoutSkipped = True
            else:
                localTotal = len(reachable)
                if preProbe and len(reachable) < len(nodes):
                    logger.info("节点连通预探测: {}/{} 个服务器可达", len(reachable), len(nodes))
                ensured = ensureXray(reachable, xrayExe, xrayDir, portBase, portWait=portWait)
            if ensured is None:
                warnings.append("xray 启动失败，跳过本地扇出")
                fanoutSkipped = True
            else:
                members, reusedXray = ensured
                logger.info("本地扇出: {} 个节点, xray 复用={}", len(members), reusedXray)
                up = waitPorts([m.localPort for m in members], portWait)
                if len(up) < len(members):
                    warnings.append(f"{len(members) - len(up)} 个本地端口未及时就绪")
                urls = [f"http://127.0.0.1:{p}" for p in up]
                probed = probeAll(urls, localTimeout, probeTarget)
                localLines = [u for u, alive, _ in probed if alive]
                saveExitIps(xrayDir, {int(urlsplit(u).port): ip
                                      for u, alive, ip in probed if alive and ip})
                logger.info("本地扇出: {} 个端口, {} 个可用", len(urls), len(localLines))
        elif not dbReadFailed:
            if allNodes:
                reasons = []
                if untested:
                    reasons.append(f"{untested} 个未实测或测速失败")
                if unbuildable:
                    reasons.append("扇出无法表达 " + _describeUnbuildable(unbuildable))
                warnings.append(f"v2rayN 库中没有可导入节点（{'、'.join(reasons)}），跳过本地扇出")
            else:
                warnings.append("v2rayN 库中没有节点，跳过本地扇出")
            fanoutSkipped = True
    if fanoutSkipped:
        teardownFanout(xrayDir, portBase)

    publicLines: list[str] = []
    publicTotal = 0
    if not publicSourceFile.is_file():
        warnings.append("公网代理源不存在")
    else:
        try:
            raw = publicSourceFile.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as e:
            raw = []
            warnings.append(f"读取公网代理源失败: {e}")
        seen: set[str] = set()
        urls: list[str] = []
        for line in raw:
            url = parseProxyLine(line)
            if url is not None and url not in seen:
                seen.add(url)
                urls.append(url)
        publicTotal = len(urls)
        if urls:
            if reverifyPublic:
                probed = probeAll(urls, publicTimeout, probeTarget)
                publicLines = [u for u, alive, _ in probed if alive]
                logger.info("公网源: {} 个, {} 个可用", publicTotal, len(publicLines))
            else:
                publicLines = list(urls)
                logger.info("公网源: {} 个（未开再验证，原样并入池）", publicTotal)

    if localLines or publicLines:
        savePoolFile(poolFile, localLines, publicLines)
        isPoolSaved = True
    else:
        isPoolSaved = False
        warnings.append("未探到可用代理，保留现有池文件")
    elapsed = time.monotonic() - startedAt
    logger.info("代理池更新完成: 本地 {}/{} 公网 {}/{} 耗时 {:.0f} 秒",
                len(localLines), localTotal, len(publicLines), publicTotal, elapsed)
    return RefreshResult(localTotal, len(localLines), publicTotal, len(publicLines),
                         elapsed, reusedXray, isPoolSaved, tuple(warnings))


# ============================================================ Actor

class ProxyPoolUpdater(QObject):
    """启动时或手动触发代理池刷新；拥有扇出 xray 进程的生命周期。"""
    started = Signal()
    finished = Signal(bool, str)
    # 扇出 xray 运行中死亡（探活失败），请求主线程走常规刷新重建池
    healRequested = Signal()

    def __init__(self, xrayDir: Path):
        super().__init__()
        self._xrayDir = xrayDir
        self._thread: threading.Thread | None = None
        self._watcher: threading.Thread | None = None
        self._stopEvent = threading.Event()
        self._lock = threading.Lock()
        self._isStopping = False

    @property
    def isRunning(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def refresh(self) -> bool:
        """后台开始刷新；已在刷新或应用正在退出时忽略，返回是否已启动。

        配置值在主线程读取后显式传入，QConfig 不允许工作线程访问。
        """
        with self._lock:
            if self.isRunning or self._isStopping:
                return False
            options = (Path(cfg.v2rayNDir.value), Path(cfg.publicProxySource.value),
                       Path(cfg.proxyPoolPath.value), int(cfg.v2rayNPortBase.value),
                       bool(cfg.v2rayNodePreProbe.value), bool(cfg.publicProxyReverify.value))
            self._thread = threading.Thread(target=self.run, args=(options,),
                                            name="proxyPoolRefresh", daemon=True)
            self._thread.start()
            return True

    def run(self, options: tuple[Path, Path, Path, int, bool, bool]) -> None:
        v2raynDir, publicSourceFile, poolFile, portBase, preProbe, reverifyPublic = options
        self.started.emit()
        try:
            result = refreshPool(v2raynDir, publicSourceFile, poolFile,
                                 self._xrayDir, portBase,
                                 preProbe=preProbe, reverifyPublic=reverifyPublic)
        except Exception:
            logger.opt(exception=True).error("代理池刷新失败")
            self.finished.emit(False, "刷新时发生异常")
            return
        message = ""
        if result.isPoolSaved:
            message = (f"本地 {result.localAlive}/{result.localTotal}，"
                       f"公网 {result.publicAlive}/{result.publicTotal}，"
                       f"耗时 {result.elapsed:.0f} 秒")
        for w in result.warnings:
            logger.warning("代理池: {}", w)
            message += f"；{w}" if message else w
        self.finished.emit(result.isPoolSaved, message or "代理池已更新")

    def startWatcher(self, intervalSeconds: float = HEAL_CHECK_INTERVAL_SECONDS) -> None:
        """周期探活扇出 xray；运行中死亡时请求主线程重建池。

        扇出是独立进程，一旦死亡（崩溃、被外部清理等）池内端口全部失联，
        下载任务只会持续换代理烧池拿不到字节（实测曾致 0 字节卡死十余小时）。
        探活本身廉价（一次进程查询）；重建必须经主线程调 refresh()
        （refresh 读取 cfg，不允许工作线程访问），故此处只发信号。
        """
        with self._lock:
            if self._watcher is not None or self._isStopping:
                return
            self._watcher = threading.Thread(target=self._watchLoop,
                                             args=(intervalSeconds,),
                                             name="proxyPoolHeal", daemon=True)
            self._watcher.start()

    def _watchLoop(self, intervalSeconds: float) -> None:
        while True:
            # wait 返回 True 表示被 shutdown 置位，退出；超时返回 False，继续下一轮探活
            if self._stopEvent.wait(intervalSeconds) or self._isStopping:
                break
            manifest = loadManifest(self._xrayDir / "manifest.json")
            if manifest is None or isXrayAlive(manifest.pid):
                continue
            logger.warning("扇出 xray (pid={}) 已不在运行，请求重建代理池", manifest.pid)
            self.healRequested.emit()

    def shutdown(self) -> None:
        """应用退出时调用：停掉自己启动的 xray，不留孤儿进程。"""
        self._isStopping = True
        self._stopEvent.set()
        self._isStopping = True
        if self._thread is not None:
            # 给启动阶段一点收尾时间；探测阶段耗时长，不阻塞退出
            self._thread.join(3)
        manifest = loadManifest(self._xrayDir / "manifest.json")
        if manifest is not None and isXrayAlive(manifest.pid):
            stopXray(manifest.pid)
        with suppress(OSError):
            (self._xrayDir / "manifest.json").unlink()
