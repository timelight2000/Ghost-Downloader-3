"""代理池更新：节点读取、xray 配置、端口分配、探测、进程生命周期与整体刷新。

xray 二进制与真实 v2rayN 库是 Windows 专属环境依赖，本文件不依赖它们：
进程生命周期用真实长驻进程（ping/sleep）驱动，探测用回环上的真实
HTTP 代理与 startServer 充当远端；真实扇出链路在开发机上冒烟验证。
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import select
import socket
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest
from aiohttp import web

from app.config.cfg import cfg
from app.services import proxy_pool_updater as ppu
from app.services.proxy_pool_updater import (
    ProxyPoolUpdater,
    V2raynNode,
    XrayMember,
    allocatePorts,
    buildXrayConfig,
    ensureXray,
    isPortFree,
    isXrayAlive,
    loadV2raynNodes,
    parseProbeOutput,
    parseProxyLine,
    probeNodesReachable,
    probeProxy,
    proxyCurlArgs,
    refreshPool,
    startXray,
    stopXray,
    waitPorts,
)

DB_COLUMNS = ("IndexId", "ConfigType", "Address", "Port", "Username", "Password",
              "Network", "Security", "StreamSecurity", "Sni", "Alpn", "Flow",
              "Fingerprint", "PublicKey", "ShortId", "SpiderX", "Mldsa65Verify",
              "RequestHost", "Path", "AllowInsecure", "ProtoExtra", "Remarks")


def buildV2raynDb(dbFile: Path, nodes: list[dict]) -> None:
    """建 v2rayN 格式的库；nodes 为字段字典列表，IndexId 从 1 起。"""
    connection = sqlite3.connect(dbFile)
    connection.execute(
        "CREATE TABLE ProfileItem (" + ", ".join(
            f"{c} INTEGER PRIMARY KEY" if c == "IndexId" else f"{c} TEXT"
            for c in DB_COLUMNS) + ")")
    connection.execute(
        "CREATE TABLE ProfileExItem (IndexId INTEGER PRIMARY KEY, Delay REAL, Speed REAL, "
        "Sort INTEGER, Message TEXT, IpInfo TEXT)")
    for i, node in enumerate(nodes, start=1):
        values = {c: "" for c in DB_COLUMNS}
        values.update(node)
        values["IndexId"] = i
        connection.execute(
            f"INSERT INTO ProfileItem VALUES ({', '.join('?' * len(DB_COLUMNS))})",
            tuple(values[c] for c in DB_COLUMNS))
        connection.execute(
            "INSERT INTO ProfileExItem (IndexId, Delay, Speed) VALUES (?, ?, ?)",
            (i, node.get("Delay", 0), node.get("Speed", 0)))
    connection.commit()
    connection.close()


def node(ct: int, **kwargs) -> V2raynNode:
    return V2raynNode(indexId=1, ct=ct, addr="a.example", port=443, **kwargs)


def freePort() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def longRunningCommand() -> list[str]:
    """与 conftest startProgram 相同的真实长驻命令。"""
    if sys.platform == "win32":
        exe = Path(os.environ["SystemRoot"]) / "System32" / "PING.EXE"
        return [str(exe), "-n", "60", "127.0.0.1"]
    return ["sleep", "60"]


def waitForDead(pid: int, timeout: float = 3.0) -> None:
    deadline = time.time() + timeout
    while isXrayAlive(pid) and time.time() < deadline:
        time.sleep(0.1)


class LoopbackHttpProxy:
    """最小 HTTP 代理：只转发绝对 URI，测试里充当公网代理。"""

    def __init__(self):
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("127.0.0.1", 0))
        self._server.listen(16)
        self.port = self._server.getsockname()[1]
        self._thread = threading.Thread(target=self.acceptLoop, daemon=True)
        self._thread.start()

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._server.close()

    def acceptLoop(self) -> None:
        while True:
            try:
                client, _ = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client: socket.socket) -> None:
        target = None
        try:
            request = b""
            while b"\r\n\r\n" not in request:
                chunk = client.recv(65536)
                if not chunk:
                    return
                request += chunk
            method, absoluteUrl, _ = request.split(b"\r\n", 1)[0].decode("latin1").split(" ", 2)
            hostPort, sep, path = absoluteUrl.split("//", 1)[1].partition("/")
            path = sep + path or "/"
            host, _, port = hostPort.partition(":")
            target = socket.create_connection((host, int(port or 80)), timeout=5)
            replaced = request.replace(absoluteUrl.encode("latin1"), path.encode("latin1"), 1)
            target.sendall(replaced)
            self.pipe(client, target)
        except Exception:
            pass
        finally:
            with contextlib.suppress(OSError):
                client.close()
            if target is not None:
                with contextlib.suppress(OSError):
                    target.close()

    @staticmethod
    def pipe(a: socket.socket, b: socket.socket) -> None:
        sockets = [a, b]
        while True:
            ready, _, _ = select.select(sockets, [], [], 10)
            if not ready:
                return
            for sock in ready:
                with contextlib.suppress(OSError):
                    data = sock.recv(65536)
                if not data:
                    return
                (b if sock is a else a).sendall(data)


@pytest.fixture
def loopbackProxy():
    proxy = LoopbackHttpProxy()
    yield proxy
    proxy.close()


async def okHandler(request):
    return web.Response(text="ok")


class BackgroundHttpServer:
    """独立事件循环线程上的 aiohttp 回环服务器。

    探测经外部进程 curl 完成：若服务器与 curl 同线程，
    同步的 subprocess.run 会阻塞事件循环，服务器无法应答。
    """

    def __init__(self):
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        assert self._ready.wait(10), "后台服务器未就绪"

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_until_complete(self._serveForever())

    async def _serveForever(self) -> None:
        # 单协程内完成启动与常驻：Windows proactor 循环不允许
        # run_until_complete 之后再 run_forever
        app = web.Application()
        app.router.add_get("/{path:.*}", okHandler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        self.port = runner.addresses[0][1]
        self._ready.set()
        self._stopEvent = asyncio.Event()
        try:
            await self._stopEvent.wait()
        finally:
            await runner.cleanup()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/file"

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._stopEvent.set)
        self._thread.join(5)


@pytest.fixture
def httpServer():
    server = BackgroundHttpServer()
    yield server
    server.close()


def freeRunBase(count: int = 1) -> int:
    """找一段连续空闲端口，返回首口（缩小测试与系统分配端口的竞态窗口）。"""
    port = freePort()
    while not all(isPortFree(p) for p in range(port, port + count)):
        port += 1
    return port


# ============================================================ 节点读取

def test_load_nodes_returns_all_without_speed_filter(tmp_path):
    dbFile = tmp_path / "guiNDB.db"
    buildV2raynDb(dbFile, [
        {"ConfigType": 1, "Address": "a.example", "Port": "443", "Password": "u1", "Remarks": "n1",
         "Speed": 0, "Delay": 10},
        {"ConfigType": 5, "Address": "b.example", "Port": "8443", "Password": "u2", "Security": "tls",
         "Remarks": "n2", "Speed": 12.5, "Delay": 25},
        {"ConfigType": 99, "Address": "c.example", "Port": "443", "Remarks": "n3",
         "Speed": 9.0, "Delay": 9},
    ])
    nodes = loadV2raynNodes(dbFile, tmp_path)
    assert [n.indexId for n in nodes] == [1, 2, 3]
    assert [n.isSupported for n in nodes] == [True, True, False]
    assert [n.delay for n in nodes] == [10.0, 25.0, 9.0]
    assert nodes[0].addr == "a.example"
    assert nodes[0].port == 443
    assert nodes[0].password == "u1"
    assert nodes[1].remarks == "n2"


def test_load_nodes_without_profile_ex_item_defaults_delay_zero(tmp_path):
    """旧库没有 ProfileExItem 表：delay 按 0（未实测）处理，节点不进扇出。"""
    dbFile = tmp_path / "guiNDB.db"
    connection = sqlite3.connect(dbFile)
    connection.execute(
        "CREATE TABLE ProfileItem (IndexId INTEGER PRIMARY KEY, ConfigType TEXT, "
        "Address TEXT, Port TEXT, Remarks TEXT)")
    connection.execute("INSERT INTO ProfileItem VALUES (1, '1', 'a.example', '443', 'n1')")
    connection.commit()
    connection.close()
    nodes = loadV2raynNodes(dbFile, tmp_path)
    assert len(nodes) == 1
    assert nodes[0].delay == 0.0
    assert not nodes[0].isSupported


def test_unencrypted_vless_excluded_from_fanout():
    """无加密 VLESS 被 xray 26+ 拒收：带 TLS/Reality 的可用，裸 vless 必须排除，否则整个扇出起不来。"""
    assert not node(5, delay=1).isSupported
    assert node(5, security="tls", delay=1).isSupported
    assert node(5, sni="x.example", delay=1).isSupported
    assert node(5, publicKey="pk", delay=1).isSupported
    assert node(5, network="ws", security="xtls", delay=1).isSupported


def test_unmeasured_node_excluded_from_fanout():
    """严格模式：Delay<=0（未实测/测速失败）的节点不导入扇出。"""
    assert not node(1).isSupported
    assert not node(1, delay=0).isSupported
    assert not node(1, delay=-1).isSupported
    assert node(1, delay=0.1).isSupported


def test_load_nodes_reads_db_while_v2rayn_holds_it(tmp_path):
    """v2rayN 运行中持有库锁时，更新仍要能读到节点。"""
    dbFile = tmp_path / "guiNDB.db"
    buildV2raynDb(dbFile, [{"ConfigType": 1, "Address": "a.example", "Port": "443", "Remarks": "n1"}])
    holder = sqlite3.connect(dbFile)
    holder.execute("BEGIN IMMEDIATE")
    try:
        nodes = loadV2raynNodes(dbFile, tmp_path)
    finally:
        holder.rollback()
        holder.close()
    assert len(nodes) == 1


# ============================================================ 节点连通预探测

def tcpListener() -> tuple[socket.socket, int]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    return listener, listener.getsockname()[1]


def test_probe_nodes_reachable_filters_unreachable_and_dedups(tmp_path):
    """只保留服务器端口真可达的节点；同服务器多节点共享一次探测；顺序不变。"""
    listener, port = tcpListener()
    dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead.bind(("127.0.0.1", 0))
    dead.listen(0)
    deadPort = dead.getsockname()[1]
    dead.close()
    try:
        nodes = [
            V2raynNode(indexId=1, ct=1, addr="127.0.0.1", port=port, remarks="ok"),
            V2raynNode(indexId=2, ct=1, addr="127.0.0.1", port=deadPort, remarks="dead"),
            V2raynNode(indexId=3, ct=1, addr="127.0.0.1", port=port, remarks="dup"),
            V2raynNode(indexId=4, ct=1, addr="", port=0, remarks="noaddr"),
        ]
        kept = probeNodesReachable(nodes, tmp_path / "xray")
    finally:
        listener.close()
    assert [n.indexId for n in kept] == [1, 3]
    cache = json.loads((tmp_path / "xray" / "node_reach_cache.json").read_text(encoding="utf-8"))
    assert set(cache) == {f"127.0.0.1:{port}"}


def test_probe_nodes_reachable_cache_skips_reprobe(tmp_path):
    """TTL 内走缓存不再拨号：服务器随后下线，5 分钟内 heal 重建节点集保持可复用。"""
    listener, port = tcpListener()
    nodes = [V2raynNode(indexId=1, ct=1, addr="127.0.0.1", port=port, remarks="ok")]
    try:
        assert len(probeNodesReachable(nodes, tmp_path / "xray")) == 1
    finally:
        listener.close()
    # 监听器已关闭但缓存未过期：不再拨号，节点仍保留（与当前扇出一致可复用）
    assert len(probeNodesReachable(nodes, tmp_path / "xray")) == 1


def test_probe_nodes_reachable_expired_cache_reprobes(tmp_path):
    """过期缓存记录被丢弃：重新拨号，恢复上线的节点立即可用。"""
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    (xrayDir / "node_reach_cache.json").write_text(
        json.dumps({f"127.0.0.1:1": time.time() - ppu.REACH_CACHE_TTL - 60}), encoding="utf-8")
    listener, port = tcpListener()
    try:
        nodes = [V2raynNode(indexId=1, ct=1, addr="127.0.0.1", port=port, remarks="ok"),
                 V2raynNode(indexId=2, ct=1, addr="127.0.0.1", port=1, remarks="expired")]
        kept = probeNodesReachable(nodes, xrayDir)
    finally:
        listener.close()
    # 节点 1 重拨成功保留；节点 2 过期记录重拨后拒连，剔除
    assert [n.indexId for n in kept] == [1]


# ============================================================ xray 配置

def test_build_config_maps_each_port_to_one_node():
    members = [XrayMember(node(1, password="id1"), "n1", 11400),
               XrayMember(node(5, password="id2"), "n2", 11401)]
    config, error = buildXrayConfig(members)
    assert error is None
    assert [i["port"] for i in config["inbounds"]] == [11400, 11401]
    assert all(i["protocol"] == "mixed" and i["listen"] == "127.0.0.1" for i in config["inbounds"])
    assert [(r["inboundTag"], r["outboundTag"]) for r in config["routing"]["rules"]] == [
        ("in0", "out0"), ("in1", "out1")]
    assert [o["protocol"] for o in config["outbounds"]] == ["vmess", "vless", "freedom", "blackhole"]


def test_build_config_supports_each_protocol():
    cases = [(1, "vmess"), (3, "shadowsocks"), (4, "socks"), (5, "vless"), (6, "trojan"), (7, "hysteria")]
    for ct, protocol in cases:
        config, error = buildXrayConfig([XrayMember(node(ct, password="id"), "n", 11400)])
        assert error is None, (ct, error)
        assert config["outbounds"][0]["protocol"] == protocol


def test_build_config_hysteria_uses_renamed_protocol_and_version():
    """ct=7：26.x core 协议新名 hysteria，settings 与 hysteriaSettings 均要求 version=2
    （形状经 xray 26.11.9 convert pb 实测校验：tls/reality/masquerade 变体全过）。"""
    n = node(7, password="auth", sni="sni.example", security="reality", publicKey="pk")
    config, error = buildXrayConfig([XrayMember(n, "n", 11400)])
    assert error is None
    outbound = config["outbounds"][0]
    assert outbound["protocol"] == "hysteria"
    assert outbound["settings"] == {"version": 2, "address": "a.example", "port": 443}
    stream = outbound["streamSettings"]
    assert stream["security"] == "reality"
    assert stream["realitySettings"]["publicKey"] == "pk"
    assert stream["hysteriaSettings"] == {"version": 2, "auth": "auth"}
    assert "network" not in stream


def test_build_config_hysteria_carries_masquerade_url():
    n = node(7, password="auth", security="tls", sni="sni.example",
             protoExtra={"MasqUrl": "https://www.example.com"})
    config, error = buildXrayConfig([XrayMember(n, "n", 11400)])
    assert error is None
    stream = config["outbounds"][0]["streamSettings"]
    assert stream["security"] == "tls"
    assert stream["hysteriaSettings"]["masquerade"] == {"type": "url", "url": "https://www.example.com"}


def test_build_config_vless_reality_fills_flow_and_key():
    n = node(5, password="id", network="raw", publicKey="pk", sni="sni.example")
    config, error = buildXrayConfig([XrayMember(n, "n", 11400)])
    assert error is None
    outbound = config["outbounds"][0]
    assert outbound["settings"]["flow"] == "xtls-rprx-vision"
    assert outbound["streamSettings"]["security"] == "reality"
    assert outbound["streamSettings"]["realitySettings"]["publicKey"] == "pk"


def test_build_config_ws_carries_path_and_host():
    n = node(1, password="id", network="ws", path="/ray", requestHost="h.example",
             security="tls", sni="sni.example")
    config, error = buildXrayConfig([XrayMember(n, "n", 11400)])
    assert error is None
    stream = config["outbounds"][0]["streamSettings"]
    assert stream["wsSettings"] == {"path": "/ray", "headers": {"Host": "h.example"}}
    assert stream["tlsSettings"]["serverName"] == "sni.example"


def test_build_config_rejects_unknown_protocol():
    config, error = buildXrayConfig([XrayMember(node(99), "bad", 11400)])
    assert config is None
    assert "协议不支持" in error


# ============================================================ 端口

def test_allocate_ports_takes_sequential_free_range():
    base = freeRunBase(3)
    assert allocatePorts(base, 3) == [base, base + 1, base + 2]


def test_allocate_ports_skips_busy_port():
    base = freeRunBase(3)
    busy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    busy.bind(("127.0.0.1", base))
    busy.listen(1)
    try:
        assert allocatePorts(base, 2) == [base + 1, base + 2]
    finally:
        busy.close()


def test_wait_ports_reports_listening_port():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    try:
        assert waitPorts([port, freePort()], 1.0) == [port]
    finally:
        server.close()


# ============================================================ 探测

def test_proxy_curl_args_per_scheme():
    assert proxyCurlArgs("http://1.2.3.4:8080") == ["--proxy", "http://1.2.3.4:8080"]
    assert proxyCurlArgs("https://1.2.3.4:8443") == ["--proxy", "https://1.2.3.4:8443"]
    assert proxyCurlArgs("socks5://1.2.3.4:1080") == ["--socks5-hostname", "1.2.3.4:1080"]
    assert proxyCurlArgs("socks5h://1.2.3.4:1080") == ["--socks5-hostname", "1.2.3.4:1080"]
    assert proxyCurlArgs("socks4a://1.2.3.4:1080") == ["--socks4a", "1.2.3.4:1080"]
    assert proxyCurlArgs("ftp://1.2.3.4:21") == []


def test_parse_probe_output():
    assert parseProbeOutput(b'"93.184.216.34"\n200') == (True, "93.184.216.34")
    assert parseProbeOutput(b'{"ip":"93.184.216.34"}\n200') == (True, "93.184.216.34")
    assert parseProbeOutput(b"ok\n204") == (True, None)
    assert parseProbeOutput(b"forbidden\n403") == (False, None)
    assert parseProbeOutput(b"") == (False, None)


def test_probe_proxy_live_reports_alive(loopbackProxy, httpServer):
    alive, _ = probeProxy(f"http://127.0.0.1:{loopbackProxy.port}", 8.0, httpServer.url)
    assert alive


def test_probe_proxy_dead_reports_dead(httpServer):
    alive, _ = probeProxy(f"http://127.0.0.1:{freePort()}", 3.0, httpServer.url)
    assert not alive


# ============================================================ 代理行解析

def test_parse_proxy_line_accepts_pool_formats():
    assert parseProxyLine("http://1.2.3.4:8080") == "http://1.2.3.4:8080"
    assert parseProxyLine("1.2.3.4:8080") == "http://1.2.3.4:8080"
    assert parseProxyLine("1.2.3.4:8080:u:p") == "http://u:p@1.2.3.4:8080"
    assert parseProxyLine("socks5://1.2.3.4:1080") == "socks5://1.2.3.4:1080"
    assert parseProxyLine("# 注释") is None
    assert parseProxyLine("") is None
    assert parseProxyLine("not-a-proxy") is None


# ============================================================ xray 进程

def test_start_xray_launches_process_and_reports_pid(tmp_path):
    pid = startXray(longRunningCommand(), tmp_path / "xray" / "xray.log")
    assert pid is not None
    try:
        assert isXrayAlive(pid)
        assert (tmp_path / "xray" / "xray.log").is_file()
    finally:
        stopXray(pid)
        waitForDead(pid)
    assert not isXrayAlive(pid)


def test_start_xray_missing_binary_returns_none(tmp_path):
    assert startXray([str(tmp_path / "nope.exe"), "run"], tmp_path / "log.txt") is None


def test_start_xray_ready_port_waits_for_listener(tmp_path):
    """readyPort 模式：端口开始监听才返回 pid（监听晚于进程启动出现）。"""
    port = freePort()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ready = threading.Event()

    def delayedListen():
        time.sleep(0.5)
        listener.bind(("127.0.0.1", port))
        listener.listen(4)
        ready.set()

    thread = threading.Thread(target=delayedListen, daemon=True)
    thread.start()
    pid = startXray(longRunningCommand(), tmp_path / "x.log",
                    readyPort=port, readyTimeout=10)
    try:
        assert pid is not None
        assert ready.is_set()
    finally:
        stopXray(pid)
        waitForDead(pid)
        listener.close()


def test_start_xray_ready_port_none_when_process_dies_late(tmp_path):
    """进程在端口监听前退出（配置被 core 拒收）：必须返回 None 而不是"暂活"pid。

    旧实现固定睡 0.5s 再探活，配置加载慢于 0.5s 时漏判，死 pid 写进 manifest。
    """
    shortLived = [sys.executable, "-c", "import time; time.sleep(0.4)"]
    started = time.monotonic()
    pid = startXray(shortLived, tmp_path / "x.log",
                    readyPort=freePort(), readyTimeout=10)
    assert pid is None
    assert time.monotonic() - started < 5


def test_start_xray_ready_port_timeout_kills_process(tmp_path):
    """超时端口仍未监听：杀掉进程并返回 None，不留占端口的僵尸进程。"""
    assert startXray(longRunningCommand(), tmp_path / "x.log",
                     readyPort=freePort(), readyTimeout=0.8) is None


def test_ensure_xray_real_start_survives_late_config_rejection(tmp_path):
    """真实启动路径回归：xray 熬过旧 0.5s 探活窗口后才因配置被拒而退出
    （3844 节点扇出实测场景），必须定位排除坏节点并重建，而不是写死 pid。"""
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    impl = xrayDir / "fake_xray_impl.py"
    impl.write_text(
        "import json, socket, sys, time\n"
        "configFile = sys.argv[sys.argv.index('-c') + 1]\n"
        "cfg = json.load(open(configFile, encoding='utf-8'))\n"
        "port = cfg['inbounds'][0]['port']\n"
        "state = configFile + '.runs'\n"
        "try:\n"
        "    runs = int(open(state, encoding='utf-8').read() or '0')\n"
        "except OSError:\n"
        "    runs = 0\n"
        "runs += 1\n"
        "open(state, 'w', encoding='utf-8').write(str(runs))\n"
        "if runs == 1:\n"
        "    time.sleep(0.8)\n"
        "    print('Failed to start: main: failed to load config files: [c] > infra/conf: '\n"
        "          'failed to build outbound config with tag out0 > infra/conf: '\n"
        "          'REALITY only supports RAW, XHTTP and gRPC for now.', flush=True)\n"
        "    sys.exit(1)\n"
        "s = socket.socket()\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('127.0.0.1', port))\n"
        "s.listen(16)\n"
        "time.sleep(300)\n",
        encoding="utf-8")
    bat = xrayDir / "xray.bat"
    bat.write_text(f'@echo off\r\n"{sys.executable}" "{impl}" %*\r\n', encoding="ascii")
    bad = V2raynNode(indexId=1, ct=5, addr="b.example", port=443, password="id1",
                     network="ws", security="reality", remarks="bad-reality-ws")
    good = V2raynNode(indexId=2, ct=1, addr="g.example", port=443,
                      password="id2", remarks="good")
    try:
        members, reused = ensureXray([bad, good], bat, xrayDir, freePort())
        assert reused is False
        assert [m.node.indexId for m in members] == [2]
        dropped = json.loads((xrayDir / "dropped_nodes.json").read_text(encoding="utf-8"))
        assert dropped == {"cts": [], "nodeIds": [1]}
        assert isXrayAlive(manifestPid(xrayDir))
    finally:
        stopXray(manifestPid(xrayDir))
        waitForDead(manifestPid(xrayDir))


def ensureWithFakeXray(xrayDir: Path, nodes: list[V2raynNode], portBase: int):
    def start(configFile):
        return startXray(longRunningCommand(), xrayDir / "xray.log")
    return ensureXray(nodes, xrayDir / "xray.exe", xrayDir, portBase, start=start)


def manifestPid(xrayDir: Path) -> int:
    return ppu.loadManifest(xrayDir / "manifest.json").pid


def test_ensure_xray_reuses_live_process(tmp_path):
    xrayDir = tmp_path / "xray"
    nodes = [V2raynNode(1, 1, "a.example", 443, remarks="n1"),
             V2raynNode(2, 5, "b.example", 8443, password="id", remarks="n2")]
    try:
        members, reused = ensureWithFakeXray(xrayDir, nodes, freePort())
        assert reused is False
        firstPid = manifestPid(xrayDir)
        members2, reused2 = ensureWithFakeXray(xrayDir, nodes, freePort())
        assert reused2 is True
        assert [m.localPort for m in members2] == [m.localPort for m in members]
        assert manifestPid(xrayDir) == firstPid
    finally:
        stopXray(manifestPid(xrayDir))
        waitForDead(manifestPid(xrayDir))


def test_ensure_xray_restarts_when_nodes_change(tmp_path):
    xrayDir = tmp_path / "xray"
    first = [V2raynNode(1, 1, "a.example", 443, remarks="n1")]
    second = [V2raynNode(2, 5, "b.example", 8443, password="id", remarks="n2")]
    try:
        _, reused = ensureWithFakeXray(xrayDir, first, freePort())
        assert reused is False
        oldPid = manifestPid(xrayDir)
        _, reused2 = ensureWithFakeXray(xrayDir, second, freePort())
        assert reused2 is False
        newPid = manifestPid(xrayDir)
        assert newPid != oldPid
        waitForDead(oldPid)
        assert not isXrayAlive(oldPid)
    finally:
        stopXray(manifestPid(xrayDir))
        waitForDead(manifestPid(xrayDir))


def test_ensure_xray_recovers_stale_manifest(tmp_path):
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    stalePid = 999999
    ppu.saveTextAtomically(xrayDir / "manifest.json",
                           json.dumps({"pid": stalePid, "nodeIds": [1], "ports": [11400]}))
    nodes = [V2raynNode(1, 1, "a.example", 443, remarks="n1")]
    try:
        _, reused = ensureWithFakeXray(xrayDir, nodes, freePort())
        assert reused is False
        assert manifestPid(xrayDir) != stalePid
    finally:
        stopXray(manifestPid(xrayDir))
        waitForDead(manifestPid(xrayDir))


def test_ensure_xray_drops_unsupported_protocol_and_reuses(tmp_path):
    """core 不支持某协议（unknown config id）：排除该协议节点后重建，排除记录落盘，再次调用直接复用进程。"""
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    calls = {"n": 0}

    def start(configFile):
        calls["n"] += 1
        if calls["n"] == 1:
            (xrayDir / "xray_pool.log").write_text(
                "Xray 26.11.9 (Xray, Penetrates Everything.)\n"
                "Failed to start: main: failed to load config files: [c] > infra/conf: "
                "failed to build outbound config with tag out1 > infra/conf: "
                "unknown config id: hysteria2\n",
                encoding="utf-8")
            return None
        return startXray(longRunningCommand(), xrayDir / "xray_pool.log")

    nodes = [V2raynNode(1, 1, "a.example", 443, remarks="vmess"),
             V2raynNode(2, 7, "b.example", 443, password="pw", remarks="hysteria2")]
    try:
        members, reused = ensureXray(nodes, xrayDir / "xray.exe", xrayDir, freePort(), start=start)
        assert reused is False
        assert calls["n"] == 2
        assert [m.node.ct for m in members] == [1]
        dropped = json.loads((xrayDir / "dropped_nodes.json").read_text(encoding="utf-8"))
        assert dropped == {"cts": [7], "nodeIds": []}
        members2, reused2 = ensureXray(nodes, xrayDir / "xray.exe", xrayDir, freePort(), start=start)
        assert reused2 is True
        assert calls["n"] == 2
        assert [m.node.ct for m in members2] == [1]
    finally:
        stopXray(manifestPid(xrayDir))
        waitForDead(manifestPid(xrayDir))


def test_ensure_xray_drops_single_bad_node_and_reuses(tmp_path):
    """单个节点配置被新 core 拒收（tag 定位）：只排除该节点，同协议其余节点保留。"""
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    calls = {"n": 0}

    def start(configFile):
        calls["n"] += 1
        if calls["n"] == 1:
            (xrayDir / "xray_pool.log").write_text(
                "Xray 26.11.9\n"
                "Failed to start: main: failed to load config files: [c] > infra/conf: "
                "failed to build outbound config with tag out1 > infra/conf: "
                "failed to build stream settings for outbound detour > "
                "Failed to build TLS config.\n",
                encoding="utf-8")
            return None
        return startXray(longRunningCommand(), xrayDir / "xray_pool.log")

    nodes = [V2raynNode(1, 5, "a.example", 443, password="id1", sni="a.example", remarks="good"),
             V2raynNode(2, 5, "b.example", 443, password="id2", sni="b.example", remarks="bad"),
             V2raynNode(3, 5, "c.example", 443, password="id3", sni="c.example", remarks="good2")]
    try:
        members, reused = ensureXray(nodes, xrayDir / "xray.exe", xrayDir, freePort(), start=start)
        assert reused is False
        assert calls["n"] == 2
        assert [m.node.indexId for m in members] == [1, 3]
        dropped = json.loads((xrayDir / "dropped_nodes.json").read_text(encoding="utf-8"))
        assert dropped == {"cts": [], "nodeIds": [2]}
        members2, reused2 = ensureXray(nodes, xrayDir / "xray.exe", xrayDir, freePort(), start=start)
        assert reused2 is True
        assert calls["n"] == 2
        assert [m.node.indexId for m in members2] == [1, 3]
    finally:
        stopXray(manifestPid(xrayDir))
        waitForDead(manifestPid(xrayDir))


def test_parse_fatal_node_reads_last_failure(tmp_path):
    logFile = tmp_path / "xray_pool.log"
    logFile.write_text(
        "Xray 26.11.9\n"
        "Failed to start: main: ... unknown config id: trojan\n"
        "Xray 26.11.9\n"
        "Failed to start: main: ... failed to build outbound config with tag out5 ...\n",
        encoding="utf-8")
    assert ppu.parseFatalNode(logFile) == (None, 5)
    logFile.write_text(
        "Failed to start: main: ... unknown config id: hysteria2\n",
        encoding="utf-8")
    assert ppu.parseFatalNode(logFile) == (7, None)
    # 26.x core 更名后的新名同样要能定位到 CT=7
    logFile.write_text(
        "Failed to start: main: ... unknown config id: hysteria\n",
        encoding="utf-8")
    assert ppu.parseFatalNode(logFile) == (7, None)
    logFile.write_text("Failed to start: main: port already in use\n", encoding="utf-8")
    assert ppu.parseFatalNode(logFile) == (None, None)
    assert ppu.parseFatalNode(tmp_path / "missing.log") == (None, None)


# ============================================================ 整体刷新

def test_refresh_pool_merges_live_proxies(tmp_path, loopbackProxy, httpServer):
    """刷新后池文件只剩探活的代理：本地扇出源缺失时跳过并告警。"""
    target = httpServer.url
    dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead.bind(("127.0.0.1", 0))
    dead.listen(0)
    deadPort = dead.getsockname()[1]
    sourceFile = tmp_path / "source.txt"
    sourceFile.write_text(
        "# 注释行\n"
        f"http://127.0.0.1:{loopbackProxy.port}\n"
        f"http://127.0.0.1:{deadPort}\n"
        f"http://127.0.0.1:{loopbackProxy.port}\n"
        "not-a-proxy\n",
        encoding="utf-8")
    poolFile = tmp_path / "pool" / "proxy.txt"
    poolFile.parent.mkdir()
    poolFile.write_text("stale content", encoding="utf-8")
    try:
        result = refreshPool(tmp_path / "v2rayn-missing", sourceFile, poolFile,
                             tmp_path / "xray", 11400, probeTarget=target, publicTimeout=5.0,
                             reverifyPublic=True)
    finally:
        dead.close()
    proxies = [line for line in poolFile.read_text(encoding="utf-8").splitlines()
               if line and not line.startswith("#")]
    assert proxies == [f"http://127.0.0.1:{loopbackProxy.port}"]
    assert result.publicTotal == 2
    assert result.publicAlive == 1
    assert result.localTotal == 0
    assert result.isPoolSaved
    assert any("v2rayN 目录不存在" in w for w in result.warnings)


def test_refresh_pool_keeps_pool_when_nothing_alive(tmp_path, httpServer):
    """两个来源都探不到可用代理时，旧池文件原样保留。"""
    target = httpServer.url
    dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead.bind(("127.0.0.1", 0))
    dead.listen(0)
    deadPort = dead.getsockname()[1]
    sourceFile = tmp_path / "source.txt"
    sourceFile.write_text(f"http://127.0.0.1:{deadPort}\n", encoding="utf-8")
    poolFile = tmp_path / "proxy.txt"
    poolFile.write_text("precious old pool", encoding="utf-8")
    try:
        result = refreshPool(tmp_path / "v2rayn-missing", sourceFile, poolFile,
                             tmp_path / "xray", 11400, probeTarget=target, publicTimeout=3.0,
                             reverifyPublic=True)
    finally:
        dead.close()
    assert not result.isPoolSaved
    assert poolFile.read_text(encoding="utf-8") == "precious old pool"
    assert any("保留现有池文件" in w for w in result.warnings)


def test_refresh_pool_pre_probes_nodes_before_fanout(tmp_path, monkeypatch,
                                                      loopbackProxy, httpServer):
    """扇出只建给真可达节点：死节点不分配扇出端口，也不进可用性探测。"""
    listener, port = tcpListener()
    dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead.bind(("127.0.0.1", 0))
    dead.listen(0)
    deadPort = dead.getsockname()[1]
    dead.close()
    v2raynDir = tmp_path / "v2rayn"
    (v2raynDir / "guiConfigs").mkdir(parents=True)
    buildV2raynDb(v2raynDir / "guiConfigs" / "guiNDB.db", [
        {"ConfigType": 1, "Address": "127.0.0.1", "Port": str(port), "Remarks": "alive", "Delay": 10},
        {"ConfigType": 1, "Address": "127.0.0.1", "Port": str(deadPort), "Remarks": "dead", "Delay": 10},
    ])
    xrayExe = v2raynDir / "bin" / "xray" / "xray.exe"
    xrayExe.parent.mkdir(parents=True)
    xrayExe.write_bytes(b"fake")

    captured: dict = {}

    def fakeStartXray(command, logFile, readyPort=0, readyTimeout=20.0):
        captured["config"] = json.loads(Path(command[3]).read_text(encoding="utf-8"))
        captured["pid"] = startXray(longRunningCommand(), logFile)
        return captured["pid"]

    monkeypatch.setattr(ppu, "startXray", fakeStartXray)
    sourceFile = tmp_path / "source.txt"
    sourceFile.write_text(f"http://127.0.0.1:{loopbackProxy.port}\n", encoding="utf-8")
    poolFile = tmp_path / "proxy.txt"
    try:
        result = refreshPool(v2raynDir, sourceFile, poolFile, tmp_path / "xray",
                             freeRunBase(1), probeTarget=httpServer.url,
                             localTimeout=5.0, publicTimeout=5.0, portWait=1.0,
                             preProbe=True, reverifyPublic=True)
    finally:
        if captured.get("pid") is not None:
            stopXray(captured["pid"])
            waitForDead(captured["pid"])
        listener.close()
    # 死节点被预探测剔除：扇出配置只有一个成员
    assert len(captured["config"]["inbounds"]) == 1
    assert result.localTotal == 1
    # 假 xray 不监听扇出端口 → 本地 0 可用，但公网代理照常并入池
    assert result.localAlive == 0
    assert result.publicAlive == 1
    proxies = [line for line in poolFile.read_text(encoding="utf-8").splitlines()
               if line and not line.startswith("#")]
    assert proxies == [f"http://127.0.0.1:{loopbackProxy.port}"]


def test_refresh_pool_trusts_delay_without_pre_probe(tmp_path, monkeypatch):
    """预探测关闭（默认）：delay>0 的节点直接进扇出配置，服务器不可达也不预剔除。"""
    dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead.bind(("127.0.0.1", 0))
    dead.listen(0)
    deadPort = dead.getsockname()[1]
    dead.close()
    v2raynDir = tmp_path / "v2rayn"
    (v2raynDir / "guiConfigs").mkdir(parents=True)
    buildV2raynDb(v2raynDir / "guiConfigs" / "guiNDB.db", [
        {"ConfigType": 1, "Address": "127.0.0.1", "Port": str(deadPort), "Remarks": "dead", "Delay": 10},
    ])
    xrayExe = v2raynDir / "bin" / "xray" / "xray.exe"
    xrayExe.parent.mkdir(parents=True)
    xrayExe.write_bytes(b"fake")

    captured: dict = {}

    def fakeStartXray(command, logFile, readyPort=0, readyTimeout=20.0):
        captured["config"] = json.loads(Path(command[3]).read_text(encoding="utf-8"))
        captured["pid"] = startXray(longRunningCommand(), logFile)
        return captured["pid"]

    monkeypatch.setattr(ppu, "startXray", fakeStartXray)
    sourceFile = tmp_path / "source.txt"
    sourceFile.write_text("# empty\n", encoding="utf-8")
    poolFile = tmp_path / "proxy.txt"
    try:
        result = refreshPool(v2raynDir, sourceFile, poolFile, tmp_path / "xray",
                             freeRunBase(1), probeTarget="http://127.0.0.1:1/never",
                             localTimeout=2.0, publicTimeout=2.0, portWait=1.0)
    finally:
        if captured.get("pid") is not None:
            stopXray(captured["pid"])
            waitForDead(captured["pid"])
    # 未开预探测：死节点照进扇出（信任 v2rayN 实测），可用性由池内换代理兜底
    assert len(captured["config"]["inbounds"]) == 1
    assert result.localTotal == 1


def test_refresh_pool_strict_mode_imports_nothing_when_unmeasured(tmp_path, monkeypatch):
    """严格模式：库中无 delay>0 节点时一个不导入（不建扇出），并明确告警。"""
    v2raynDir = tmp_path / "v2rayn"
    (v2raynDir / "guiConfigs").mkdir(parents=True)
    buildV2raynDb(v2raynDir / "guiConfigs" / "guiNDB.db", [
        {"ConfigType": 1, "Address": "a.example", "Port": "443", "Remarks": "untested", "Delay": 0},
        {"ConfigType": 1, "Address": "b.example", "Port": "443", "Remarks": "failed", "Delay": -1},
    ])
    xrayExe = v2raynDir / "bin" / "xray" / "xray.exe"
    xrayExe.parent.mkdir(parents=True)
    xrayExe.write_bytes(b"fake")
    # 跳过扇出会触发旧扇出拆解，其清扫查全局进程表：隔离之，避免误伤本机扇出
    monkeypatch.setattr(ppu, "sweepOrphanFanout", lambda portBase, kill=None: 0)
    sourceFile = tmp_path / "source.txt"
    sourceFile.write_text("# empty\n", encoding="utf-8")
    poolFile = tmp_path / "proxy.txt"
    result = refreshPool(v2raynDir, sourceFile, poolFile, tmp_path / "xray", 11400)
    assert result.localTotal == 0
    assert any("未实测或测速失败" in w for w in result.warnings)
    assert not result.isPoolSaved
    assert not (tmp_path / "xray" / "manifest.json").exists()


def test_refresh_pool_stops_old_fanout_when_no_importable_nodes(tmp_path, monkeypatch):
    """跳过本地扇出时拆解旧扇出：manifest 记录的进程被停、manifest 删除，
    不留孤儿进程占端口（节点库整体重导入后无实测节点时实测发生）。"""
    v2raynDir = tmp_path / "v2rayn"
    (v2raynDir / "guiConfigs").mkdir(parents=True)
    buildV2raynDb(v2raynDir / "guiConfigs" / "guiNDB.db", [
        {"ConfigType": 1, "Address": "a.example", "Port": "443", "Remarks": "untested", "Delay": 0},
    ])
    xrayExe = v2raynDir / "bin" / "xray" / "xray.exe"
    xrayExe.parent.mkdir(parents=True)
    xrayExe.write_bytes(b"fake")
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    oldPid = startXray(longRunningCommand(), xrayDir / "xray_pool.log")
    ppu.saveTextAtomically(xrayDir / "manifest.json",
                           json.dumps({"pid": oldPid, "nodeIds": [1], "ports": [11400]}))
    swept: list[int] = []
    monkeypatch.setattr(ppu, "sweepOrphanFanout",
                        lambda portBase, kill=None: swept.append(portBase) or 0)
    sourceFile = tmp_path / "source.txt"
    sourceFile.write_text("# empty\n", encoding="utf-8")
    poolFile = tmp_path / "proxy.txt"
    try:
        result = refreshPool(v2raynDir, sourceFile, poolFile, xrayDir, 11400)
    finally:
        waitForDead(oldPid)
    assert not isXrayAlive(oldPid)
    assert not (xrayDir / "manifest.json").exists()
    assert swept == [11400]
    assert any("未实测或测速失败" in w for w in result.warnings)


def test_refresh_pool_warns_unbuildable_protocols(tmp_path, monkeypatch):
    """delay>0 但扇出无法表达的协议（如 TUIC）：其余节点照常导入，被跳过的按 CT 告警。"""
    v2raynDir = tmp_path / "v2rayn"
    (v2raynDir / "guiConfigs").mkdir(parents=True)
    buildV2raynDb(v2raynDir / "guiConfigs" / "guiNDB.db", [
        {"ConfigType": 8, "Address": "a.example", "Port": "443", "Password": "p", "Remarks": "tuic", "Delay": 30},
        {"ConfigType": 1, "Address": "b.example", "Port": "443", "Remarks": "vmess", "Delay": 10},
    ])
    xrayExe = v2raynDir / "bin" / "xray" / "xray.exe"
    xrayExe.parent.mkdir(parents=True)
    xrayExe.write_bytes(b"fake")

    captured: dict = {}

    def fakeStartXray(command, logFile, readyPort=0, readyTimeout=20.0):
        captured["config"] = json.loads(Path(command[3]).read_text(encoding="utf-8"))
        captured["pid"] = startXray(longRunningCommand(), logFile)
        return captured["pid"]

    monkeypatch.setattr(ppu, "startXray", fakeStartXray)
    sourceFile = tmp_path / "source.txt"
    sourceFile.write_text("# empty\n", encoding="utf-8")
    poolFile = tmp_path / "proxy.txt"
    try:
        result = refreshPool(v2raynDir, sourceFile, poolFile, tmp_path / "xray",
                             freeRunBase(1), probeTarget="http://127.0.0.1:1/never",
                             localTimeout=2.0, publicTimeout=2.0, portWait=1.0)
    finally:
        if captured.get("pid") is not None:
            stopXray(captured["pid"])
            waitForDead(captured["pid"])
    assert len(captured["config"]["inbounds"]) == 1
    assert [o["protocol"] for o in captured["config"]["outbounds"][:1]] == ["vmess"]
    assert any("扇出无法表达" in w and "CT=8" in w for w in result.warnings)


def test_refresh_pool_public_source_as_is_without_reverify(tmp_path):
    """再验证关闭（默认）：公网源原样并入池（含实测不可达的条目），不逐条外连。"""
    dead = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead.bind(("127.0.0.1", 0))
    dead.listen(0)
    deadPort = dead.getsockname()[1]
    dead.close()
    sourceFile = tmp_path / "source.txt"
    sourceFile.write_text(
        f"http://127.0.0.1:{deadPort}\n"
        f"socks5://127.0.0.1:{deadPort}\n",
        encoding="utf-8")
    poolFile = tmp_path / "proxy.txt"
    try:
        result = refreshPool(tmp_path / "v2rayn-missing", sourceFile, poolFile,
                             tmp_path / "xray", 11400)
    finally:
        dead.close()
    assert result.publicTotal == 2
    assert result.publicAlive == 2
    proxies = [line for line in poolFile.read_text(encoding="utf-8").splitlines()
               if line and not line.startswith("#")]
    assert proxies == [f"http://127.0.0.1:{deadPort}", f"socks5://127.0.0.1:{deadPort}"]


def test_sweep_orphan_fanout_kills_only_fingerprinted():
    """清扫只杀命令行含扇出配置指纹的 xray：读不到命令行的（提升权限）、
    v2rayN 自带的、端口不在窗口内的，一律不碰。"""
    killed: list[int] = []
    ourCmd = ('D:\\app\\GhostDownloader\\proxy_pool_xray\\xray.exe run -c '
              '"D:\\app\\GhostDownloader\\proxy_pool_xray\\xray_pool.json"')
    v2raynCmd = 'D:\\opencode\\myproxy\\v2rayN-windows-64\\bin\\xray\\xray.exe run -c config.json'
    n = ppu.sweepOrphanFanout(11400, window=1024,
                              listening={11400: {100}, 11401: {200}, 11402: {300}, 14000: {400}},
                              xrayCmdLines={100: ourCmd, 200: v2raynCmd, 300: "", 400: ourCmd},
                              kill=killed.append)
    assert n == 1
    assert killed == [100]


def test_tear_down_fanout_stops_live_pid_and_sweeps(tmp_path):
    """拆解旧扇出：manifest 记录的存活进程被停、manifest 删除，清扫接力并拿到同一 kill。"""
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    pid = startXray(longRunningCommand(), xrayDir / "xray.log")
    ppu.saveTextAtomically(xrayDir / "manifest.json",
                           json.dumps({"pid": pid, "nodeIds": [1], "ports": [11400]}))
    swept: list[tuple] = []
    try:
        n = ppu.teardownFanout(xrayDir, 11400,
                               sweep=lambda portBase, kill=None: swept.append((portBase, kill)) or 2)
    finally:
        waitForDead(pid)
    assert not isXrayAlive(pid)
    assert not (xrayDir / "manifest.json").exists()
    assert n == 3
    assert swept == [(11400, ppu.stopXray)]


def test_tear_down_fanout_dead_pid_deletes_manifest_only(tmp_path):
    """manifest 进程已死：只删 manifest 不重复杀，清扫照常接力。"""
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    killed: list[int] = []
    ppu.saveTextAtomically(xrayDir / "manifest.json",
                           json.dumps({"pid": 1, "nodeIds": [1], "ports": [11400]}))
    n = ppu.teardownFanout(xrayDir, 11400, isAlive=lambda pid: False,
                           kill=killed.append, sweep=lambda portBase, kill=None: 1)
    assert n == 1
    assert killed == []
    assert not (xrayDir / "manifest.json").exists()


def test_tear_down_fanout_no_state_is_noop(tmp_path):
    """无 manifest 无孤儿：拆解为空操作。"""
    assert ppu.teardownFanout(tmp_path / "xray", 11400,
                              isAlive=lambda pid: False,
                              sweep=lambda portBase, kill=None: 0) == 0


def test_run_system_text_tolerates_gbk_output(tmp_path):
    """系统工具按系统代码页输出（中文 Windows 为 GBK），进程却可能处于 UTF-8 模式
    （PYTHONUTF8=1）：解码不得抛异常，ASCII 内容不得丢失——丢了则清扫端口表为空，
    孤儿 xray 清扫静默失效（实测启动时报 UnicodeDecodeError）。"""
    script = tmp_path / "gbk_tool.py"
    script.write_text(
        "import sys\n"
        "sys.stdout.buffer.write(\n"
        "    '  协议  本地地址'.encode('gbk')\n"
        "    + b'\\r\\nTCP    0.0.0.0:11400    0.0.0.0:0    LISTENING    123\\r\\n')",
        encoding="utf-8")
    text = ppu._runSystemText([sys.executable, str(script)], 10)
    assert "TCP" in text and "11400" in text and "LISTENING" in text


def test_run_system_text_returns_empty_on_failure():
    """工具退出非零或启动失败都返回空串：调用方按"无数据"兜底，不得中断刷新。"""
    assert ppu._runSystemText([sys.executable, "-c", "import sys; sys.exit(3)"], 10) == ""
    assert ppu._runSystemText(["definitely-not-a-real-tool-xyz"], 10) == ""


# ============================================================ Actor

def test_updater_refresh_reports_result(config, tmp_path, qtbot):
    cfg.v2rayNDir.value = str(tmp_path / "v2rayn-missing")
    cfg.publicProxySource.value = str(tmp_path / "source-missing.txt")
    cfg.proxyPoolPath.value = str(tmp_path / "pool" / "proxy.txt")
    updater = ProxyPoolUpdater(tmp_path / "xray")
    result = []
    updater.finished.connect(lambda ok, message: result.append((ok, message)))
    with qtbot.waitSignal(updater.finished, timeout=15000):
        assert updater.refresh()
        assert not updater.refresh()  # 重入被忽略
    ok, message = result[0]
    assert not ok
    assert "v2rayN 目录不存在" in message


def test_updater_shutdown_stops_own_xray(tmp_path):
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    pid = startXray(longRunningCommand(), xrayDir / "xray.log")
    ppu.saveTextAtomically(xrayDir / "manifest.json",
                           json.dumps({"pid": pid, "nodeIds": [1], "ports": [11400]}))
    ProxyPoolUpdater(xrayDir).shutdown()
    waitForDead(pid)
    assert not isXrayAlive(pid)


def test_watcher_requests_heal_when_xray_dies(tmp_path, qtbot):
    """扇出 xray 运行中死亡：探活发现后请求重建池，用户侧表现为代理池自动恢复可用。"""
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    pid = startXray(longRunningCommand(), xrayDir / "xray.log")
    ppu.saveTextAtomically(xrayDir / "manifest.json",
                           json.dumps({"pid": pid, "nodeIds": [1], "ports": [11400]}))
    stopXray(pid)
    waitForDead(pid)
    updater = ProxyPoolUpdater(xrayDir)
    try:
        with qtbot.waitSignal(updater.healRequested, timeout=15000):
            updater.startWatcher(intervalSeconds=0.2)
    finally:
        updater.shutdown()


def test_watcher_stays_quiet_when_xray_alive(tmp_path, qtbot):
    """扇出 xray 存活：探活窗口内不触发重建，池不受打扰。"""
    xrayDir = tmp_path / "xray"
    xrayDir.mkdir()
    pid = startXray(longRunningCommand(), xrayDir / "xray.log")
    ppu.saveTextAtomically(xrayDir / "manifest.json",
                           json.dumps({"pid": pid, "nodeIds": [1], "ports": [11400]}))
    updater = ProxyPoolUpdater(xrayDir)
    fired: list[int] = []
    updater.healRequested.connect(lambda: fired.append(1))
    try:
        updater.startWatcher(intervalSeconds=0.2)
        qtbot.wait(1200)  # 覆盖多个探活窗口
        assert not fired
    finally:
        updater.shutdown()
    stopXray(pid)
    waitForDead(pid)
