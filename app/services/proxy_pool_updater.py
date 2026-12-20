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
import shutil
import socket
import sqlite3
import subprocess
import tempfile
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

# v2rayN ConfigType：1 vmess / 3 shadowsocks / 4 socks5 / 5 vless / 6 trojan / 7 hysteria2
PROTOCOLS = (1, 3, 4, 5, 6, 7)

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
        return self.ct in PROTOCOLS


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

def loadV2raynNodes(dbFile: Path) -> list[V2raynNode]:
    """读 v2rayN 节点库，返回全部节点（不做测速过滤，可用性由探测把关）。

    v2rayN 运行时会持有库文件锁，先复制到临时文件再只读打开。
    """
    tmpDir = Path(tempfile.gettempdir()) / "opencode"
    tmpDir.mkdir(exist_ok=True)
    tmpFile = tmpDir / f"ndb_ro_{int(time.time() * 1000)}.db"
    shutil.copy2(dbFile, tmpFile)
    for ext in ("-wal", "-shm"):
        if dbFile.parent.joinpath(dbFile.name + ext).is_file():
            shutil.copy2(dbFile.parent / (dbFile.name + ext), tmpFile.parent / (tmpFile.name + ext))
    connection = sqlite3.connect(f"file:{tmpFile}?mode=ro", uri=True)
    try:
        available = {row[1] for row in connection.execute("PRAGMA table_info(ProfileItem)")}
        select = ["p.IndexId"]
        for column, _ in PROFILE_FIELDS:
            select.append(f"p.{column}" if column in available else "NULL")
        rows = connection.execute(
            f"SELECT {', '.join(select)} FROM ProfileItem p ORDER BY p.IndexId").fetchall()
    finally:
        connection.close()
        with suppress(OSError):
            tmpFile.unlink()

    nodes = []
    for row in rows:
        indexId, *values = row
        data = dict(zip(("ct", "addr", "port", "username", "password", "network", "security",
                         "streamSecurity", "sni", "alpn", "flow", "fingerprint", "publicKey",
                         "shortId", "spiderX", "mldsa65Verify", "requestHost", "path",
                         "allowInsecure", "protoExtra", "remarks"), values))
        try:
            data["ct"] = int(data["ct"] or 0)
        except (TypeError, ValueError):
            data["ct"] = 0
        try:
            data["port"] = int(data["port"] or 0)
        except (TypeError, ValueError):
            data["port"] = 0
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
        tls = {"serverName": node.sni,
               "fingerprint": node.fingerprint or "chrome",
               "allowInsecure": node.allowInsecure}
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
    if ct == 7:  # hysteria2
        srv = {"address": addr, "port": port, "password": node.password}
        if node.sni:
            srv["sni"] = node.sni
        salamander = node.protoExtra.get("SalamanderPass") or ""
        srv["obfs"] = "salamander" if salamander else "none"
        if salamander:
            srv["obfsPassword"] = salamander
        return {"tag": "out", "protocol": "hysteria2", "settings": {"servers": [srv]}}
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

def startXray(command: list[str], logFile: Path) -> int | None:
    """启动 xray 进程（隐藏窗口，日志追加到文件）；返回 pid，启动失败返回 None。"""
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
    time.sleep(0.5)
    if process.poll() is not None:
        return None
    return process.pid


def isXrayAlive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
                               capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.SubprocessError):
            return False
        for line in r.stdout.splitlines():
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


def ensureXray(nodes: list[V2raynNode], xrayExe: Path, xrayDir: Path, portBase: int,
               start=None) -> tuple[list[XrayMember], bool] | None:
    """确保扇出 xray 在跑且与节点集匹配；返回 (成员列表, 是否复用)。启动失败返回 None。

    节点集不变且进程存活时复用端口不重启；否则杀掉自己启动的旧进程再重建。
    start 注入自定义启动器（测试用），默认用 xray 二进制。
    """
    nodeIds = [n.indexId for n in nodes]
    manifestFile = xrayDir / "manifest.json"
    configFile = xrayDir / "xray_pool.json"
    manifest = loadManifest(manifestFile)
    if manifest is not None:
        if manifest.nodeIds == nodeIds and isXrayAlive(manifest.pid):
            members = [XrayMember(node=n, label=n.remarks or f"{n.addr}:{n.port}", localPort=p)
                       for n, p in zip(nodes, manifest.ports)]
            return members, True
        if isXrayAlive(manifest.pid):
            stopXray(manifest.pid)
            time.sleep(0.5)
        with suppress(OSError):
            manifestFile.unlink()
    ports = allocatePorts(portBase, len(nodes))
    if ports is None:
        logger.error("扇出端口分配失败：{} 起没有足够空闲端口", portBase)
        return None
    members = [XrayMember(node=n, label=n.remarks or f"{n.addr}:{n.port}", localPort=p)
               for n, p in zip(nodes, ports)]
    config, error = buildXrayConfig(members)
    if config is None:
        logger.error("生成 xray 配置失败: {}", error)
        return None
    xrayDir.mkdir(parents=True, exist_ok=True)
    saveTextAtomically(configFile, json.dumps(config, indent=1, ensure_ascii=False))
    if start is None:
        start = lambda c: startXray([str(xrayExe), "run", "-c", str(c)], xrayDir / "xray_pool.log")
    pid = start(configFile)
    if pid is None:
        logger.error("xray 启动失败，日志见 {}", xrayDir / "xray_pool.log")
        return None
    saveTextAtomically(manifestFile, json.dumps(
        {"pid": pid, "nodeIds": nodeIds, "ports": [m.localPort for m in members]}, indent=1))
    return members, False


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

def refreshPool(v2raynDir: Path, publicSourceFile: Path, poolFile: Path, xrayDir: Path,
                portBase: int, probeTarget: str = PROBE_TARGET,
                localTimeout: float = 8.0, publicTimeout: float = 6.0,
                portWait: float = 15.0) -> RefreshResult:
    """刷新代理池：v2rayN 节点扇出本地端口 + 公网源探测，合并后覆盖池文件。

    两个来源都探不到可用代理时保留旧池文件，防止误清空。
    """
    startedAt = time.monotonic()
    warnings: list[str] = []
    localLines: list[str] = []
    localTotal = 0
    reusedXray = False

    dbFile = v2raynDir / "guiConfigs" / "guiNDB.db"
    xrayExe = v2raynDir / "bin" / "xray" / "xray.exe"
    if not v2raynDir.is_dir():
        warnings.append("v2rayN 目录不存在，跳过本地扇出")
    elif not dbFile.is_file():
        warnings.append("v2rayN 库 guiNDB.db 缺失，跳过本地扇出")
    elif not xrayExe.is_file():
        warnings.append("xray.exe 缺失，跳过本地扇出")
    else:
        try:
            allNodes = loadV2raynNodes(dbFile)
        except (OSError, sqlite3.Error) as e:
            allNodes = []
            warnings.append(f"读取 v2rayN 库失败: {e}")
        nodes = [n for n in allNodes if n.isSupported]
        if not nodes:
            warnings.append("v2rayN 库中没有可用节点")
        else:
            localTotal = len(nodes)
            ensured = ensureXray(nodes, xrayExe, xrayDir, portBase)
            if ensured is None:
                warnings.append("xray 启动失败，跳过本地扇出")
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
            probed = probeAll(urls, publicTimeout, probeTarget)
            publicLines = [u for u, alive, _ in probed if alive]
            logger.info("公网源: {} 个, {} 个可用", publicTotal, len(publicLines))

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

    def __init__(self, xrayDir: Path):
        super().__init__()
        self._xrayDir = xrayDir
        self._thread: threading.Thread | None = None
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
                       Path(cfg.proxyPoolPath.value), int(cfg.v2rayNPortBase.value))
            self._thread = threading.Thread(target=self.run, args=(options,),
                                            name="proxyPoolRefresh", daemon=True)
            self._thread.start()
            return True

    def run(self, options: tuple[Path, Path, Path, int]) -> None:
        v2raynDir, publicSourceFile, poolFile, portBase = options
        self.started.emit()
        try:
            result = refreshPool(v2raynDir, publicSourceFile, poolFile,
                                 self._xrayDir, portBase)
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

    def shutdown(self) -> None:
        """应用退出时调用：停掉自己启动的 xray，不留孤儿进程。"""
        self._isStopping = True
        if self._thread is not None:
            # 给启动阶段一点收尾时间；探测阶段耗时长，不阻塞退出
            self._thread.join(3)
        manifest = loadManifest(self._xrayDir / "manifest.json")
        if manifest is not None and isXrayAlive(manifest.pid):
            stopXray(manifest.pid)
        with suppress(OSError):
            (self._xrayDir / "manifest.json").unlink()
