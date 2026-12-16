from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from aiohttp import web

from app.config.cfg import cfg
from app.models.pack import PackServices
from app.models.task import ResourceTaskOptions, TaskError, TaskOptions
from http_pack.pack import HttpPack
from http_pack.task import HttpTask
from tests.helpers import buildFileContent, buildRangeHandler, startSilentServer

CONTENT = buildFileContent(1000)


@pytest.fixture(params=["desktop", "android"])
def engine(startEngine, request):
    return startEngine(request.param)


@pytest.fixture
def http(engine):
    services = PackServices(coroutineRunner=engine.coroutineRunner, speedMeter=engine.speedMeter)
    engine.featureService.register(HttpPack(services))
    return engine.featureService


def buildNamedHandler(name: str, requests: list[web.Request] | None = None):
    rangeHandler = buildRangeHandler(CONTENT)

    async def handler(request: web.Request) -> web.Response:
        if requests is not None:
            requests.append(request)
        response = await rangeHandler(request)
        response.headers["Content-Disposition"] = f'attachment; filename="{name}"'
        return response
    return handler


async def test_parse_unclaimed_link_adds_plain_file(http, startServer):
    url = await startServer(buildNamedHandler("report.bin"))

    task = await http.parse(TaskOptions(url=f"{url}?id=1"))

    assert isinstance(task, HttpTask)
    assert task.name == "report.bin"
    assert task.fileSize == len(CONTENT)
    assert task.url == f"{url}?id=1"


async def test_parse_many_links_to_one_server(http, startServer):
    url = await startServer(buildNamedHandler("report.bin"))

    tasks = await asyncio.wait_for(
        asyncio.gather(*(http.parse(TaskOptions(url=f"{url}?id={i}")) for i in range(12))), 10)

    assert [task.name for task in tasks] == ["report.bin"] * 12


async def test_parse_resource_with_size_sends_no_request(http, startServer):
    requests = []
    url = await startServer(buildNamedHandler("a.zip", requests))

    task = await http.parse(ResourceTaskOptions(url=url, name="a.zip", size=len(CONTENT), canUseRangeRequests=True))

    assert task.name == "a.zip"
    assert requests == []


async def test_parse_applies_identity_preset_over_browser_headers(http, startServer, monkeypatch):
    requests: list[web.Request] = []
    url = await startServer(buildNamedHandler("preset.bin", requests))
    monkeypatch.setattr(
        cfg.identityPresets,
        "value",
        [{
            "name": "LocalPreset",
            "isEnabled": True,
            "clientProfile": "raw",
            "userAgent": "pan.baidu.com",
            "hosts": ["127.0.0.1"],
        }],
    )
    browserUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0.0.0 Safari/537.36"

    task = await http.parse(ResourceTaskOptions(
        url=url,
        headers={
            "user-agent": browserUa,
            "sec-ch-ua": '"Google Chrome";v="140"',
            "cookie": "sid=xyz",
        },
        sourceUserAgent=browserUa,
    ))

    assert isinstance(task, HttpTask)
    assert len(requests) == 1
    seen = {k.lower(): v for k, v in requests[0].headers.items()}
    assert seen["user-agent"] == "pan.baidu.com"
    assert not any(k.startswith("sec-ch-ua") for k in seen)
    assert seen["cookie"] == "sid=xyz"


def enablePool(tmp_path: Path, lines: list[str]):
    """开启代理池。本文件经 http_pack.* 命名空间导入，须操作同一模块的全局池。"""
    import http_pack.proxy_pool as poolModule

    proxyFile = tmp_path / "proxy.txt"
    proxyFile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cfg.proxyPoolPath.value = str(proxyFile)
    cfg.proxyPoolEnabled.value = True
    pool = poolModule.getProxyPool()
    assert pool is not None
    return pool


async def test_parse_skips_blackhole_proxy_and_proves_next(http, startServer, tmp_path, monkeypatch):
    import http_pack.pack as packModule
    import http_pack.proxy_pool as poolModule
    monkeypatch.setattr(packModule, "PROBE_TIMEOUT", 1)

    origin = await startServer(buildNamedHandler("report.bin"))
    silent, port = await startSilentServer()
    try:
        pool = enablePool(tmp_path, [f"http://127.0.0.1:{port}", origin.rsplit("/", 1)[0]])
        entries = {e.url: e for e in pool.entries}
        entries[f"http://127.0.0.1:{port}"].reputation = 200  # 确保黑洞代理先被抽中

        task = await http.parse(TaskOptions(url=origin))

        assert task.name == "report.bin"
        assert task.fileSize == len(CONTENT)
        blackhole = entries[f"http://127.0.0.1:{port}"]
        working = entries[origin.rsplit("/", 1)[0]]
        assert blackhole.blacklisted is True
        assert blackhole.reputation == 199
        assert working.blacklisted is False
        assert working.proven is True
        assert working.reputation == 101  # 探测成功 +1
    finally:
        silent.close()
        await silent.wait_closed()
        poolModule._proxyPool = None


async def test_parse_neutral_on_http_error_then_next(http, startServer, tmp_path):
    import http_pack.proxy_pool as poolModule

    origin = await startServer(buildNamedHandler("report.bin"))

    async def forbidden(request: web.Request) -> web.Response:
        return web.Response(status=403)

    blocked = await startServer(forbidden)  # 该服务器充当恒返回 403 的代理
    try:
        pool = enablePool(tmp_path, [blocked.rsplit("/", 1)[0], origin.rsplit("/", 1)[0]])
        entries = {e.url: e for e in pool.entries}
        entries[blocked.rsplit("/", 1)[0]].reputation = 200  # 确保 403 代理先被抽中

        task = await http.parse(TaskOptions(url=origin))

        assert task.name == "report.bin"
        assert task.fileSize == len(CONTENT)
        assert entries[blocked.rsplit("/", 1)[0]].blacklisted is False  # 收到响应：中立不标黑
        assert entries[blocked.rsplit("/", 1)[0]].reputation == 200  # 中立归还不动信誉（保持预设值）
        assert entries[origin.rsplit("/", 1)[0]].proven is True
    finally:
        poolModule._proxyPool = None


async def test_parse_rejects_cooldown_page_then_proves_next(http, startServer, tmp_path):
    """冷却出口的 200+592B 错误页：收到响应属服务器行为，中立不标黑，换出口后解析成功。"""
    import http_pack.proxy_pool as poolModule

    origin = await startServer(buildNamedHandler("report.bin"))

    async def cooldownPage(request: web.Request) -> web.Response:
        return web.Response(status=200, body=b"x" * 592, headers={"Content-Type": "text/html"})

    cooldown = await startServer(cooldownPage)
    try:
        pool = enablePool(tmp_path, [cooldown.rsplit("/", 1)[0], origin.rsplit("/", 1)[0]])
        entries = {e.url: e for e in pool.entries}
        entries[cooldown.rsplit("/", 1)[0]].reputation = 200  # 确保冷却代理先被抽中

        task = await http.parse(TaskOptions(url=origin))

        assert task.name == "report.bin"
        assert task.fileSize == len(CONTENT)
        assert entries[cooldown.rsplit("/", 1)[0]].blacklisted is False  # 中立不标黑
        assert entries[cooldown.rsplit("/", 1)[0]].reputation == 200
        assert entries[origin.rsplit("/", 1)[0]].proven is True
    finally:
        poolModule._proxyPool = None


async def test_parse_fails_on_cooldown_page_via_fallback_request(http, startServer):
    """首探无 Content-Length 走 0-0 回退、回退仍返回 592B 错误页时同样拒绝该出口。"""

    async def cooldownNoCl(request: web.Request) -> web.Response:
        if request.headers.get("Range") == "bytes=0-0":
            return web.Response(status=200, body=b"x" * 592)
        return web.Response(status=200, body=b"")

    url = await startServer(cooldownNoCl)

    with pytest.raises(Exception, match="冷却错误页"):
        await http.parse(TaskOptions(url=url))


async def test_parse_fails_when_all_proxies_dead(http, tmp_path):
    import http_pack.proxy_pool as poolModule

    pool = enablePool(tmp_path, ["http://127.0.0.1:1", "http://127.0.0.1:2"])
    try:
        with pytest.raises(TaskError, match="所有代理解析均失败"):
            await http.parse(TaskOptions(url="http://example.com/file.bin"))

        assert all(e.blacklisted for e in pool.entries)
    finally:
        poolModule._proxyPool = None


async def test_parse_fails_on_empty_pool(http, tmp_path):
    import http_pack.proxy_pool as poolModule

    enablePool(tmp_path, ["# only comments"])
    try:
        with pytest.raises(TaskError, match="代理池为空"):
            await http.parse(TaskOptions(url="http://example.com/file.bin"))
    finally:
        poolModule._proxyPool = None
