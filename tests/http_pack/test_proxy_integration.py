from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from aiohttp import web

from app.config.cfg import cfg
from app.models.task import Task, TaskError, TaskStatus
from features.http_pack import proxy_pool
from features.http_pack.task import HttpTask, HttpTaskStep
from tests.helpers import buildFileContent, buildRangeHandler, runStep, startSilentServer, waitUntil


@pytest.fixture(autouse=True)
def resetPool():
    proxy_pool._proxyPool = None
    yield
    proxy_pool._proxyPool = None


def enablePool(tmp_path: Path, lines: list[str]) -> proxy_pool.ProxyPool:
    proxyFile = tmp_path / "proxy.txt"
    proxyFile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cfg.proxyPoolPath.value = str(proxyFile)
    cfg.proxyPoolEnabled.value = True
    pool = proxy_pool.getProxyPool()
    assert pool is not None
    return pool


def buildStep(url: str, tmp_path: Path, *, fileSize: int, subworkerCount: int = 1,
              canUseRangeRequests: bool = True) -> tuple[HttpTask, HttpTaskStep]:
    step = HttpTaskStep(stepIndex=0, url=url, fileSize=fileSize, subworkerCount=subworkerCount,
                        canUseRangeRequests=canUseRangeRequests, clientProfile="raw")
    task = HttpTask(name="test.bin", url=url, outputFolder=tmp_path, fileSize=fileSize, steps=[step])
    task.setStatus(TaskStatus.RUNNING)
    return task, step


async def test_blackhole_proxy_is_blacklisted_and_rotated(config, startServer, tmp_path, monkeypatch):
    import features.http_pack.task as httpTaskModule
    monkeypatch.setattr(httpTaskModule, "STREAM_READ_TIMEOUT", 2)

    content = buildFileContent(2048)
    origin = await startServer(buildRangeHandler(content))  # 源服务器同时充当可用的正向代理
    silent, port = await startSilentServer()
    try:
        pool = enablePool(tmp_path, [f"http://127.0.0.1:{port}", origin.rsplit("/", 1)[0]])
        entries = {e.url: e for e in pool.entries}
        entries[f"http://127.0.0.1:{port}"].reputation = 200  # 确保黑洞先被抽中

        task, step = buildStep(origin, tmp_path, fileSize=len(content))

        await runStep(step)

        assert (tmp_path / "test.bin").read_bytes() == content
        blackhole = entries[f"http://127.0.0.1:{port}"]
        working = entries[origin.rsplit("/", 1)[0]]
        assert blackhole.blacklisted is True
        assert blackhole.reputation == 199
        assert working.blacklisted is False
        assert working.reputation == 101  # 完成 +1
        assert working.proven is True
    finally:
        silent.close()
        await silent.wait_closed()


async def test_slow_proxy_swaps_after_two_bad_windows(config, startServer, tmp_path, monkeypatch):
    import features.http_pack.task as httpTaskModule
    monkeypatch.setattr(httpTaskModule, "WINDOW_SECONDS", 2)
    monkeypatch.setattr(httpTaskModule, "MIN_WINDOW_BYTES", 1024)

    content = buildFileContent(1024)
    origin = await startServer(buildRangeHandler(content))

    async def slowHandler(request: web.Request) -> web.StreamResponse:
        # 作为代理接收绝对形式请求，按路径 /file 路由；每次只发 32 字节
        response = web.StreamResponse(status=200, headers={"Content-Length": str(len(content))})
        await response.prepare(request)
        for offset in range(0, len(content), 32):
            await response.write(content[offset:offset + 32])
            await asyncio.sleep(0.4)
        return response

    slowApp = web.Application()
    slowApp.router.add_get("/{path:.*}", slowHandler)
    slowRunner = web.AppRunner(slowApp)
    await slowRunner.setup()
    slowSite = web.TCPSite(slowRunner, "127.0.0.1", 0)
    await slowSite.start()
    slowBase = f"http://127.0.0.1:{slowRunner.addresses[0][1]}"
    try:
        pool = enablePool(tmp_path, [slowBase, origin.rsplit("/", 1)[0]])
        entries = {e.url: e for e in pool.entries}
        entries[slowBase].reputation = 200  # 确保慢代理先被抽中

        task, step = buildStep(origin, tmp_path, fileSize=len(content))

        await runStep(step)

        assert (tmp_path / "test.bin").read_bytes() == content
        slow = entries[slowBase]
        working = entries[origin.rsplit("/", 1)[0]]
        assert slow.blacklisted is True
        assert slow.reputation == 199
        assert working.reputation == 101
        assert working.proven is True
    finally:
        await slowRunner.cleanup()


async def test_download_rejects_cooldown_page_and_rotates(config, startServer, tmp_path, monkeypatch):
    """首片确认大小收到 200+592B 冷却错误页：不得覆写探测大小，中立换代理后正常下载。"""
    import features.http_pack.task as httpTaskModule
    monkeypatch.setattr(httpTaskModule, "STREAM_READ_TIMEOUT", 2)

    content = buildFileContent(2048)
    origin = await startServer(buildRangeHandler(content))  # 源服务器同时充当可用的正向代理

    async def cooldownPage(request: web.Request) -> web.Response:
        return web.Response(status=200, body=b"x" * 592, headers={"Content-Type": "text/html"})

    cooldown = await startServer(cooldownPage)
    pool = enablePool(tmp_path, [cooldown.rsplit("/", 1)[0], origin.rsplit("/", 1)[0]])
    entries = {e.url: e for e in pool.entries}
    entries[cooldown.rsplit("/", 1)[0]].reputation = 200  # 确保冷却代理先被抽中

    task, step = buildStep(origin, tmp_path, fileSize=len(content))

    await runStep(step)

    assert (tmp_path / "test.bin").read_bytes() == content
    assert task.fileSize == len(content)  # 未被 592 覆写
    assert entries[cooldown.rsplit("/", 1)[0]].blacklisted is False  # 收到响应：中立不标黑
    assert entries[cooldown.rsplit("/", 1)[0]].reputation == 200
    assert entries[origin.rsplit("/", 1)[0]].proven is True


async def test_run_rejects_html_cooldown_page_larger_than_small_file(config, startServer, tmp_path, monkeypatch):
    """冷却页比小文件还大时不得误判为文件已更新：html 内容类型仍要拒绝并换代理。"""
    import features.http_pack.task as httpTaskModule
    monkeypatch.setattr(httpTaskModule, "STREAM_READ_TIMEOUT", 2)

    content = buildFileContent(300)
    origin = await startServer(buildRangeHandler(content))  # 源服务器同时充当可用的正向代理

    async def largeCooldownPage(request: web.Request) -> web.Response:
        return web.Response(status=200, body=b"x" * 592, headers={"Content-Type": "text/html"})

    cooldown = await startServer(largeCooldownPage)
    pool = enablePool(tmp_path, [cooldown.rsplit("/", 1)[0], origin.rsplit("/", 1)[0]])
    entries = {e.url: e for e in pool.entries}
    entries[cooldown.rsplit("/", 1)[0]].reputation = 200  # 确保冷却代理先被抽中

    task, step = buildStep(origin, tmp_path, fileSize=300)

    await runStep(step)

    assert (tmp_path / "test.bin").read_bytes() == content
    assert task.fileSize == 300  # 探测大小未被页面大小覆写
    assert entries[cooldown.rsplit("/", 1)[0]].blacklisted is False  # 收到响应：中立不标黑
    assert entries[origin.rsplit("/", 1)[0]].proven is True


async def test_download_trusts_server_size_drift_at_least_1mb(config, startServer, tmp_path):
    """确认大小与探测值不符但 ≥1MB：视为服务端文件已更新，采信新大小。"""
    content = buildFileContent(1114112)  # 1MB + 64KB
    origin = await startServer(buildRangeHandler(content))

    # 探测到的大小偏小（文件在探测后被更新）
    task, step = buildStep(origin, tmp_path, fileSize=1048576)

    await runStep(step)

    assert (tmp_path / "test.bin").read_bytes() == content
    assert task.fileSize == len(content)


async def test_empty_pool_fails_task(config, startServer, tmp_path):
    origin = await startServer(buildRangeHandler(buildFileContent(100)))
    enablePool(tmp_path, ["# only comments"])

    task, step = buildStep(origin, tmp_path, fileSize=100)

    with pytest.raises(TaskError, match="代理池为空"):
        await runStep(step)


async def test_cancel_releases_held_proxies(config, startServer, tmp_path):
    content = buildFileContent(2048)
    origin = await startServer(buildRangeHandler(content))

    async def trickle(request: web.Request) -> web.StreamResponse:
        # 每 0.1s 滴 32B：整个下载约 6.4s，保证代理占用期远长于轮询间隔，取消必落在传输中途
        response = web.StreamResponse(status=200, headers={"Content-Length": str(len(content))})
        await response.prepare(request)
        for offset in range(0, len(content), 32):
            await response.write(content[offset:offset + 32])
            await asyncio.sleep(0.1)
        return response

    trickleApp = web.Application()
    trickleApp.router.add_get("/{path:.*}", trickle)
    trickleRunner = web.AppRunner(trickleApp)
    await trickleRunner.setup()
    trickleSite = web.TCPSite(trickleRunner, "127.0.0.1", 0)
    await trickleSite.start()
    try:
        # 池里只有这一个慢代理：抽取无随机性，快代理秒完会漏掉 in_use 窗口
        pool = enablePool(tmp_path, [f"http://127.0.0.1:{trickleRunner.addresses[0][1]}"])

        task, step = buildStep(origin, tmp_path, fileSize=len(content))
        run = asyncio.create_task(runStep(step))
        await waitUntil(lambda: any(e.in_use for e in pool.entries), timeout=5)
        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await run

        assert task.status == TaskStatus.PAUSED
        assert all(not e.in_use for e in pool.entries)
        assert pool.available_count() == 1
    finally:
        await trickleRunner.cleanup()


async def test_non_http_pack_ignores_pool(config, startServer, tmp_path, monkeypatch):
    import features.http_pack.task as httpTaskModule
    monkeypatch.setattr(httpTaskModule, "STREAM_READ_TIMEOUT", 2)

    content = buildFileContent(1000)
    origin = await startServer(buildRangeHandler(content))
    silent, port = await startSilentServer()
    try:
        # 池里只有黑洞代理；zip 包的 range step 不走池，应直连完成
        enablePool(tmp_path, [f"http://127.0.0.1:{port}"])

        step = HttpTaskStep(stepIndex=0, url=origin, fileSize=300, httpByteOffset=200,
                            subworkerCount=1, canUseRangeRequests=True, clientProfile="raw")
        task = Task(name="test.bin", url=origin, packId="zip", outputFolder=tmp_path,
                    fileSize=300, steps=[step])
        task.setStatus(TaskStatus.RUNNING)

        await runStep(step)

        assert (tmp_path / "test.bin").read_bytes() == content[200:500]
    finally:
        silent.close()
        await silent.wait_closed()


async def test_pool_proxy_creds_are_not_logged(config, startServer, tmp_path):
    from loguru import logger

    content = buildFileContent(100)
    origin = await startServer(buildRangeHandler(content))
    silent, port = await startSilentServer()
    logs: list[str] = []
    sinkId = logger.add(lambda msg: logs.append(str(msg)), level="INFO")
    try:
        enablePool(tmp_path, [f"http://topsecret:password123@127.0.0.1:{port}"])
        # 池里只有一个黑洞代理，任务会持续换回它；日志不得出现凭据
        task, step = buildStep(origin, tmp_path, fileSize=len(content))
        try:
            await asyncio.wait_for(runStep(step), timeout=10)
        except (TaskError, asyncio.TimeoutError):
            pass
        joined = "\n".join(logs)
        assert "topsecret" not in joined
        assert "password123" not in joined
    finally:
        logger.remove(sinkId)
        silent.close()
        await silent.wait_closed()
