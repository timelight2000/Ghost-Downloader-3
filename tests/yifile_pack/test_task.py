from __future__ import annotations

import asyncio
from pathlib import Path
from urllib.parse import quote

import pytest
from aiohttp import web
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.models.pack import PackServices
from app.models.task import TaskError, TaskOptions, TaskStatus
from http_pack.pack import HttpPack
from tests.helpers import buildFileContent, buildRangeHandler, waitUntil
from yifile_pack import extract as yifile_extract
from yifile_pack.decrypt import CHUNK, makeKey
from yifile_pack.extract import (
    ExtractError,
    ExtractResult,
    extract,
    extractLink,
    parseSharePage,
    parseShareUrl,
)
from http_pack.task import HttpTaskStep
from yifile_pack.pack import YifilePack
from yifile_pack.task import YifileDecryptStep, YifileLinkStep, YifileTask

PASS = "test-pass-1"
PLAIN = buildFileContent(300_000)
# 1x1 透明 PNG（验证码接口返回体）
PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000a49444154789c626001000000050001"
    "0d0a2db40000000049454e44ae426082"
)
# 真实 yifile 验证码样本（ZEK5，OCR 基准）
SAMPLE_PNG = Path(__file__).resolve().parents[1] / "samples" / "yifile_captcha_zek5.png"


def buildCipher(plain: bytes, password: str, chunk: int = CHUNK) -> bytes:
    """按 YiFile 规则加密（CTR 加密/解密同一算法），供测试构造密文。"""
    key, base = makeKey(password)
    out = bytearray()
    for i in range(0, len(plain), chunk):
        counter = bytearray(base)
        counter[12:16] = (i // chunk).to_bytes(4, "big")
        out += Cipher(algorithms.AES(key), modes.CTR(bytes(counter))).encryptor().update(plain[i:i + chunk])
    return bytes(out)


def buildSharePage(key: str, encrypted: bool, withCaptcha: bool, name: str = "sample.7z", size: str = "1 M") -> str:
    encryptedAttr = ' data-encrypted="1"' if encrypted else ""
    form = '<form id="free-form"><input name="verycode"/></form>' if withCaptcha else \
        '<a href="/down-v2.html?dc=1">下载</a>'
    return f"""<html><body>
    <div id="fileBox" data-key="{key}" data-csrf="csrf-1"{encryptedAttr}></div>
    <span id="FileName">{name}</span>
    <span id="FileSize">{size}</span>
    {form}
    </body></html>"""


def buildFakeYifileApp(encrypted: bool, withCaptcha: bool, content: bytes, validCode: str,
                       captchaPng: bytes | None = None) -> web.Application:
    async def share(request: web.Request) -> web.Response:
        return web.Response(text=buildSharePage(request.match_info["key"], encrypted, withCaptcha),
                            content_type="text/html")

    async def imgcode(request: web.Request) -> web.Response:
        return web.Response(body=captchaPng or PNG, content_type="image/png")

    async def ajax(request: web.Request) -> web.Response:
        form = await request.post()
        if form.get("verycode") == validCode:
            dl3 = f"http://{request.host}/file"
            return web.Response(text=f"true|/down.html?dc=1#url={quote(dl3)}", content_type="text/plain")
        return web.Response(text="NO|1", content_type="text/plain")

    dl3Handler = buildRangeHandler(content)

    async def dl3(request: web.Request) -> web.Response:
        response = await dl3Handler(request)
        response.headers["Content-Disposition"] = 'attachment; filename="sample.7z"'
        return response

    app = web.Application()
    app.router.add_get("/f/{key:.*}", share)
    app.router.add_get("/includes/imgcode.inc.php", imgcode)
    app.router.add_post("/ajax.php", ajax)
    app.router.add_get("/down-v2.html", dl3)
    app.router.add_get("/file", dl3)
    return app


@pytest.fixture(autouse=True)
def noProxyPoolByDefault(monkeypatch):
    """extract 流程测试默认走直连路径；需要池的用例自行覆盖 getProxyPool。"""
    monkeypatch.setattr(yifile_extract, "getProxyPool", lambda: None)


@pytest.fixture
async def fakeYifile():
    runners = []

    async def start(encrypted=True, withCaptcha=False, content=None, validCode="1234",
                    captchaPng=None) -> str:
        if content is None:
            content = buildCipher(PLAIN, PASS)
        app = buildFakeYifileApp(encrypted, withCaptcha, content, validCode, captchaPng)
        runner = web.AppRunner(app)
        await runner.setup()
        runners.append(runner)
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        return f"http://127.0.0.1:{runner.addresses[0][1]}"

    yield start

    for runner in runners:
        await runner.cleanup()


@pytest.fixture(params=["desktop", "android"])
def engine(startEngine, request):
    return startEngine(request.param)


@pytest.fixture
def features(engine):
    services = PackServices(coroutineRunner=engine.coroutineRunner, speedMeter=engine.speedMeter)
    for pack in (HttpPack(services), YifilePack(services)):
        engine.featureService.register(pack)
    return engine.featureService


# ── 分享链接与页面解析 ──

def test_parse_share_url_extracts_key_and_password():
    assert parseShareUrl("https://www.yifile.com/f/abc123#my-pass") == ("abc123", "my-pass")
    assert parseShareUrl("https://www.yifile.com/f/abc123") == ("abc123", "")
    assert parseShareUrl("https://www.yifile.com/f/abc123?x=1#p%20q") == ("abc123", "p q")
    assert parseShareUrl("https://example.com/f/abc123#x") is None
    assert parseShareUrl("https://www.yifile.com/index.html") is None


def test_parse_share_page_reads_metadata():
    info = parseSharePage(buildSharePage("k1", encrypted=True, withCaptcha=False))
    assert info == {"key": "k1", "csrf": "csrf-1", "encrypted": True,
                    "name": "sample.7z", "size": 1024 * 1024, "hasCaptcha": False}
    info = parseSharePage(buildSharePage("k2", encrypted=False, withCaptcha=True))
    assert info["encrypted"] is False and info["hasCaptcha"] is True


def test_parse_share_page_without_key_fails():
    with pytest.raises(ExtractError):
        parseSharePage("<html><body>no data-key</body></html>")


def test_extract_link_forms():
    assert extractLink("/down.html?dc=1#url=http%3A%2F%2Fcdn.example.com%2Fa%2Fb.7z") \
        == "http://cdn.example.com/a/b.7z"
    assert extractLink("http://cdn.example.com/a/b.7z") == "http://cdn.example.com/a/b.7z"
    assert extractLink("/down-v2.html?dc=1") == "https://www.yifile.com/down-v2.html?dc=1"


# ── 提取流程（本机伪造 YiFile） ──

async def test_extract_without_captcha_returns_direct_link(fakeYifile, monkeypatch):
    base = await fakeYifile()
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)

    result = await extract("https://www.yifile.com/f/abc123#pw-1", cookie="")

    assert result.dl3 == f"{base}/down-v2.html?dc=1"
    assert result.name == "sample.7z"
    assert result.encrypted is True
    assert result.password == "pw-1"


async def test_extract_captcha_flow_posts_ocr_code_and_returns_direct_link(fakeYifile, monkeypatch):
    base = await fakeYifile(withCaptcha=True)
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    monkeypatch.setattr(yifile_extract, "recognizeCaptcha", lambda png: ("1234", True))
    monkeypatch.setattr(yifile_extract.random, "uniform", lambda _a, _b: 0.0)

    result = await extract("https://www.yifile.com/f/abc123#pw-1", cookie="")

    assert result.dl3 == f"{base}/file"
    assert result.name == "sample.7z"


async def test_extract_fails_when_ocr_has_no_result(fakeYifile, monkeypatch):
    base = await fakeYifile(withCaptcha=True)
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    monkeypatch.setattr(yifile_extract, "recognizeCaptcha", lambda png: (None, False))

    with pytest.raises(ExtractError) as exc:
        await extract("https://www.yifile.com/f/abc123", cookie="")

    assert exc.value.reason == "captcha"


async def test_extract_fails_after_wrong_captcha(fakeYifile, monkeypatch):
    base = await fakeYifile(withCaptcha=True)
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    monkeypatch.setattr(yifile_extract, "recognizeCaptcha", lambda png: ("0000", True))
    monkeypatch.setattr(yifile_extract.random, "uniform", lambda _a, _b: 0.0)

    with pytest.raises(ExtractError) as exc:
        await extract("https://www.yifile.com/f/abc123", cookie="")

    assert exc.value.reason == "captcha"


# ── 验证码分享走浏览器路径（CF bot 信任）：决策与降级 ──

async def test_extract_captcha_share_uses_browser_when_available(fakeYifile, monkeypatch):
    """验证码分享：分享页判定需要验证码后交浏览器路径（过 CF + 模板 OCR 提交），
    不发出 curl 验证码请求（curl 无 CF 信任，提交正确码也 NO|1）。"""
    base = await fakeYifile(withCaptcha=True, validCode="1234")
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    browserCalls: list[str] = []

    async def _browser(shareUrl: str, cookie: str, password: str):
        browserCalls.append(shareUrl)
        return ExtractResult(dl3=f"{base}/file", name="sample.7z",
                             size=0, encrypted=True, password=password)

    monkeypatch.setattr("yifile_pack.browser_extract.extractWithBrowser", _browser)
    origGetCaptcha = yifile_extract.getCaptcha
    captchaCalls = 0

    async def _countingCaptcha(*_args, **_kwargs):
        nonlocal captchaCalls
        captchaCalls += 1
        return await origGetCaptcha(*_args, **_kwargs)

    monkeypatch.setattr(yifile_extract, "getCaptcha", _countingCaptcha)

    result = await extract("https://www.yifile.com/f/abc123#pw-1", cookie="")

    assert browserCalls == [f"{base}/f/abc123#pw-1"]
    assert captchaCalls == 0
    assert result.dl3 == f"{base}/file"


async def test_extract_captcha_share_browser_captcha_failure_not_fallen_back(fakeYifile, monkeypatch):
    """浏览器路径验证码 3 次未通过：直接上报，不回退 curl
    （curl 无 CF 信任，重试必 NO|1，只会烧出口配额）。"""
    base = await fakeYifile(withCaptcha=True)
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)

    async def _browserCaptchaFail(*_args, **_kwargs):
        raise ExtractError("captcha", "验证码未通过（浏览器路径 3 次失败）")

    monkeypatch.setattr("yifile_pack.browser_extract.extractWithBrowser", _browserCaptchaFail)
    origGetCaptcha = yifile_extract.getCaptcha
    captchaCalls = 0

    async def _countingCaptcha(*_args, **_kwargs):
        nonlocal captchaCalls
        captchaCalls += 1
        return await origGetCaptcha(*_args, **_kwargs)

    monkeypatch.setattr(yifile_extract, "getCaptcha", _countingCaptcha)

    with pytest.raises(ExtractError) as exc:
        await extract("https://www.yifile.com/f/abc123", cookie="")

    assert exc.value.reason == "captcha"
    assert captchaCalls == 0


async def test_extract_pool_browser_failure_not_retried_on_next_exit(fakeYifile, monkeypatch):
    """池出口场景：浏览器路径失败（本机执行，与出口无关）后闩锁，
    后续出口直接走 curl 流程，不再重复拉起浏览器。"""
    base = await fakeYifile(withCaptcha=True, validCode="ABCD")
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    monkeypatch.setattr(yifile_extract, "recognizeCaptcha", lambda png: ("0000", True))  # 错码 -> NO|1
    monkeypatch.setattr(yifile_extract.random, "uniform", lambda _a, _b: 0.0)
    # 环境 NO_PROXY 含 127.0.0.1，curl 会对回环目标绕过代理直连，删掉后代理参数才生效
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    browserCalls = 0

    async def _browserDown(*_args, **_kwargs):
        nonlocal browserCalls
        browserCalls += 1
        raise ExtractError("browser", "browser path unavailable (test)")

    monkeypatch.setattr("yifile_pack.browser_extract.extractWithBrowser", _browserDown)
    # 首个出口可用（回环直连到假服务器，验证码被拒 NO|1），第二个是死出口
    origRequest = yifile_extract._request

    async def _firstExitDirect(jar, url, **kwargs):
        if kwargs.get("proxy") == "http://127.0.0.1:1":
            kwargs.pop("proxy")
        return await origRequest(jar, url, **kwargs)

    monkeypatch.setattr(yifile_extract, "_request", _firstExitDirect)
    pool = FakePool(["http://127.0.0.1:1", "http://127.0.0.1:2"])
    monkeypatch.setattr(yifile_extract, "getProxyPool", lambda: pool)

    with pytest.raises(ExtractError) as exc:
        await extract("https://www.yifile.com/f/abc123#pw", cookie="")

    assert exc.value.reason == "other"
    assert browserCalls == 1
    assert [(e.url, s) for e, s in pool.released] == [
        ("http://127.0.0.1:1", None), ("http://127.0.0.1:2", False)]


# ── 提取走代理池：出口失败换出口，用尽直接失败（不回退本机直连） ──

class _FakeEntry:
    def __init__(self, url: str):
        self.url = url
        self.in_use = False


class FakePool:
    """替身代理池：按序发放出口（测试里全是不通地址，连接立即被拒）。"""

    def __init__(self, urls: list[str]):
        self._entries = [_FakeEntry(u) for u in urls]
        self.released: list[tuple[_FakeEntry, bool | None]] = []

    def try_acquire(self, exclude=None):
        free = [e for e in self._entries if not e.in_use]
        if not free:
            return None
        free[0].in_use = True
        return free[0]

    def try_acquire_next(self, exclude):
        free = [e for e in self._entries if not e.in_use and e not in exclude]
        if not free:
            return None
        free[0].in_use = True
        return free[0]

    def release(self, entry, success):
        entry.in_use = False
        self.released.append((entry, success))


async def test_extract_rotates_dead_pool_exits_then_fails_without_direct(fakeYifile, monkeypatch):
    """池出口全部失败时不再回退本机直连：直接报错（本机 IP 同样被标记，直连无意义）。"""
    base = await fakeYifile(withCaptcha=True, validCode="ZEK5",
                            captchaPng=SAMPLE_PNG.read_bytes())
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    monkeypatch.setattr(yifile_extract.random, "uniform", lambda _a, _b: 0.0)
    # 环境 NO_PROXY 含 127.0.0.1，curl 会对回环目标绕过代理直连、
    # "死出口"反而请求成功；删掉后代理参数才真正生效
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    pool = FakePool(["http://127.0.0.1:1", "http://127.0.0.1:2"])
    monkeypatch.setattr(yifile_extract, "getProxyPool", lambda: pool)

    with pytest.raises(ExtractError) as exc:
        await extract("https://www.yifile.com/f/abc123#pw", cookie="")

    assert exc.value.reason == "other"
    assert "直连" in exc.value.msg
    assert [(e.url, s) for e, s in pool.released] == [
        ("http://127.0.0.1:1", False), ("http://127.0.0.1:2", False)]


async def test_extract_pool_exhausted_empty_pool_fails(monkeypatch):
    """池开启但没有任何出口：不直连，直接报错。"""
    monkeypatch.setattr(yifile_extract, "getProxyPool", lambda: FakePool([]))

    with pytest.raises(ExtractError) as exc:
        await extract("https://www.yifile.com/f/abc123#pw", cookie="")

    assert exc.value.reason == "other"
    assert "无可用出口" in exc.value.msg


async def test_extract_uses_pool_exit_and_releases_on_success(fakeYifile, monkeypatch):
    """池可用时：提取经出口进行，成功后以成功归还出口（信誉累积的前提）。"""
    base = await fakeYifile(withCaptcha=True, validCode="1234")
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    monkeypatch.setattr(yifile_extract.random, "uniform", lambda _a, _b: 0.0)
    # 请求无视代理参数（回环直连到假服务器），替身池只承担"选出口"
    origRequest = yifile_extract._request

    async def _requestNoProxy(jar, url, **kwargs):
        kwargs.pop("proxy", None)
        return await origRequest(jar, url, **kwargs)

    monkeypatch.setattr(yifile_extract, "_request", _requestNoProxy)
    monkeypatch.setattr(yifile_extract, "recognizeCaptcha", lambda png: ("1234", True))
    pool = FakePool(["http://127.0.0.1:1"])
    monkeypatch.setattr(yifile_extract, "getProxyPool", lambda: pool)

    result = await extract("https://www.yifile.com/f/abc123#pw", cookie="")

    assert result.dl3 == f"{base}/file"
    assert [(e.url, s) for e, s in pool.released] == [("http://127.0.0.1:1", True)]


async def test_extract_captcha_failure_releases_neutrally_not_blacklisted(fakeYifile, monkeypatch):
    """验证码失败（NO|1）：出口可用只是 IP 被 YiFile 标记，中立归还、不标黑，
    不影响其继续用于直链下载（与网络失败标黑区分开）。"""
    base = await fakeYifile(withCaptcha=True, validCode="ABCD")
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    monkeypatch.setattr(yifile_extract, "recognizeCaptcha", lambda png: ("0000", True))  # 错码 -> NO|1
    monkeypatch.setattr(yifile_extract.random, "uniform", lambda _a, _b: 0.0)
    # 请求无视代理参数（回环直连到假服务器），出口"可用"：分享页/验证码都能取到
    origRequest = yifile_extract._request

    async def _requestNoProxy(jar, url, **kwargs):
        kwargs.pop("proxy", None)
        return await origRequest(jar, url, **kwargs)

    monkeypatch.setattr(yifile_extract, "_request", _requestNoProxy)
    pool = FakePool(["http://127.0.0.1:1"])
    monkeypatch.setattr(yifile_extract, "getProxyPool", lambda: pool)

    with pytest.raises(ExtractError):
        await extract("https://www.yifile.com/f/abc123#pw", cookie="")

    # 验证码失败 -> 中立归还（None），不是标黑（False）
    assert [(e.url, s) for e, s in pool.released] == [("http://127.0.0.1:1", None)]


# ── 解密步骤 ──

async def test_decrypt_step_decrypts_in_blocks(tmp_path, monkeypatch):
    chunk = 64 * 1024
    monkeypatch.setattr("yifile_pack.decrypt.CHUNK", chunk)
    monkeypatch.setattr("yifile_pack.task.CHUNK", chunk)
    (tmp_path / "sample.7z").write_bytes(buildCipher(PLAIN, PASS, chunk))

    task = YifileTask(name="sample.7z", url="https://www.yifile.com/f/abc#pw",
                      fileSize=len(PLAIN), outputFolder=tmp_path)
    task.addStep(YifileDecryptStep(stepIndex=1, password=PASS))

    async def waitForSpeedLimit():
        pass

    await task.decryptStep.run(lambda n: None, waitForSpeedLimit)

    assert (tmp_path / "sample.7z").read_bytes() == PLAIN
    assert not task.partPath.exists()


async def test_decrypt_step_resumes_from_block_boundary(tmp_path, monkeypatch):
    chunk = 64 * 1024
    monkeypatch.setattr("yifile_pack.decrypt.CHUNK", chunk)
    monkeypatch.setattr("yifile_pack.task.CHUNK", chunk)
    (tmp_path / "sample.7z").write_bytes(buildCipher(PLAIN, PASS, chunk))

    task = YifileTask(name="sample.7z", url="https://www.yifile.com/f/abc#pw",
                      fileSize=len(PLAIN), outputFolder=tmp_path)
    task.addStep(YifileDecryptStep(stepIndex=1, password=PASS))
    # 模拟上次已解出第一块后中断
    task.partPath.mkdir()
    (task.partPath / "decrypted").write_bytes(PLAIN[:chunk])

    async def waitForSpeedLimit():
        pass

    await task.decryptStep.run(lambda n: None, waitForSpeedLimit)

    assert (tmp_path / "sample.7z").read_bytes() == PLAIN
    assert not task.partPath.exists()


async def test_decrypt_step_fails_when_encrypted_file_missing(tmp_path):
    task = YifileTask(name="sample.7z", url="https://www.yifile.com/f/abc#pw",
                      fileSize=len(PLAIN), outputFolder=tmp_path)
    task.addStep(YifileDecryptStep(stepIndex=1, password=PASS))

    async def waitForSpeedLimit():
        pass

    with pytest.raises(TaskError):
        await task.decryptStep.run(lambda n: None, waitForSpeedLimit)


# ── 添加任务：只校验分享格式，不等直链 ──

async def test_parse_share_returns_immediately_without_resolving_link(features, downloadFolder, monkeypatch):
    async def _noRequest(*_args, **_kwargs):
        raise AssertionError("parse 不应请求分享页")
    monkeypatch.setattr(yifile_extract, "_request", _noRequest)

    task = await features.parse(
        TaskOptions(url=f"https://www.yifile.com/f/abc123#{PASS}", outputFolder=downloadFolder))

    assert isinstance(task, YifileTask)
    assert task.name == "yifile_abc123"
    assert task.fileSize == 0
    assert [type(step) for step in task.steps] == [YifileLinkStep, HttpTaskStep]
    assert task.downloadStep.url == ""
    assert task.decryptStep is None

    # 无密码分享同样接受
    plain = await features.parse(
        TaskOptions(url="https://www.yifile.com/f/abc123", outputFolder=downloadFolder))
    assert plain.name == "yifile_abc123"
    assert [type(step) for step in plain.steps] == [YifileLinkStep, HttpTaskStep]


# ── 完整任务流：后台解析定名 → 下载直链 →（解密）──

async def test_run_encrypted_share_downloads_decrypts_and_leaves_plain_file(
        features, engine, fakeYifile, monkeypatch, downloadFolder):
    base = await fakeYifile()
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)

    task = await features.parse(
        TaskOptions(url=f"https://www.yifile.com/f/abc123#{PASS}", outputFolder=downloadFolder))

    # 添加任务只校验格式：占位名、大小未知，加密与否由后台解析判定
    assert task.name == "yifile_abc123"
    assert task.fileSize == 0
    assert task.decryptStep is None

    engine.taskService.add(task)
    await waitUntil(lambda: task.status in {TaskStatus.COMPLETED, TaskStatus.FAILED}, timeout=30)

    # 后台解析定名：真名、真大小、解密步骤就位，占位文件随之改名
    assert task.status == TaskStatus.COMPLETED
    assert task.name == "sample.7z"
    assert task.fileSize == len(PLAIN)
    assert task.decryptStep is not None
    assert task.decryptStep.password == PASS
    assert (downloadFolder / "sample.7z").read_bytes() == PLAIN
    assert not (downloadFolder / "sample.7z.ghd").exists()
    assert [path.name for path in downloadFolder.iterdir()] == ["sample.7z"]


async def test_run_unencrypted_share_downloads_without_decrypt_step(
        features, engine, fakeYifile, monkeypatch, downloadFolder):
    base = await fakeYifile(encrypted=False, content=PLAIN)
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)

    task = await features.parse(
        TaskOptions(url="https://www.yifile.com/f/plain1", outputFolder=downloadFolder))

    assert task.name == "yifile_plain1"
    assert task.fileSize == 0
    assert task.decryptStep is None

    engine.taskService.add(task)
    await waitUntil(lambda: task.status in {TaskStatus.COMPLETED, TaskStatus.FAILED}, timeout=30)

    assert task.status == TaskStatus.COMPLETED
    assert task.name == "sample.7z"
    assert task.decryptStep is None
    assert (downloadFolder / "sample.7z").read_bytes() == PLAIN


# ── 直链令牌过期：后台自动换新直链并续传 ──

def buildExpiringYifileApp(content: bytes, rotateAfter: int) -> tuple[web.Application, dict]:
    """分享页直链带令牌；累计送出字节达到 rotateAfter 后令牌轮换，旧链一律 403。"""
    state = {"rotations": 0, "served": 0, "extracts": 0, "rejected": 0}

    def currentToken() -> str:
        return f"t{state['rotations'] + 1}"

    async def share(request: web.Request) -> web.Response:
        state["extracts"] += 1
        html = f"""<html><body>
        <div id="fileBox" data-key="abc123" data-csrf="csrf-1"></div>
        <span id="FileName">sample.7z</span>
        <span id="FileSize">1 M</span>
        <a href="/down-v2.html?dc=1&t={currentToken()}">下载</a>
        </body></html>"""
        return web.Response(text=html, content_type="text/html")

    async def dl3(request: web.Request) -> web.Response:
        if request.query.get("t") != currentToken():
            state["rejected"] += 1
            return web.Response(status=403, text="token expired")
        start = 0
        rangeHeader = request.headers.get("Range", "")
        if rangeHeader.startswith("bytes="):
            start = int(rangeHeader[6:].split("-", 1)[0])
        end = min(start + 40_000, len(content))  # 每次响应只送一段，迫使客户端续传
        state["served"] += end - start
        if state["served"] >= rotateAfter and state["rotations"] == 0:
            state["rotations"] += 1
        return web.Response(
            status=206, body=content[start:end],
            headers={
                "Content-Range": f"bytes {start}-{end - 1}/{len(content)}",
                "Content-Length": str(end - start),
                "Accept-Ranges": "bytes",
                "Content-Disposition": 'attachment; filename="sample.7z"',
            })

    app = web.Application()
    app.router.add_get("/f/{key:.*}", share)
    app.router.add_get("/down-v2.html", dl3)
    app.router.add_get("/file", dl3)
    return app, state


async def test_run_refreshes_expired_direct_link_and_resumes(features, engine, monkeypatch, downloadFolder):
    content = buildFileContent(300_000)
    app, state = buildExpiringYifileApp(content, rotateAfter=100_000)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    base = f"http://127.0.0.1:{runner.addresses[0][1]}"
    try:
        monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)

        task = await features.parse(
            TaskOptions(url="https://www.yifile.com/f/abc123", outputFolder=downloadFolder,
                        subworkerCount=1))
        engine.taskService.add(task)
        await waitUntil(lambda: task.status in {TaskStatus.COMPLETED, TaskStatus.FAILED}, timeout=60)

        assert task.status == TaskStatus.COMPLETED
        assert task.name == "sample.7z"
        assert (downloadFolder / "sample.7z").read_bytes() == content
        # 直链过期一次：后台自动重新解析换新链并续传，无需人工干预
        assert state["rotations"] == 1
        assert state["rejected"] >= 1
        assert state["extracts"] == 2
        assert task.downloadStep.url == f"{base}/down-v2.html?dc=1&t=t2"
    finally:
        await runner.cleanup()


# ── 更换链接：未解析的分享链接重置后由链接步骤后台重新解析 ──

async def test_relink_unresolved_share_resets_link_step(features, downloadFolder):
    old = await features.parse(
        TaskOptions(url=f"https://www.yifile.com/f/key1#{PASS}", outputFolder=downloadFolder))
    new = await features.parse(
        TaskOptions(url="https://www.yifile.com/f/key2#new-pass", outputFolder=downloadFolder))

    old.relink(new)

    assert old.url == "https://www.yifile.com/f/key2#new-pass"
    assert old.name == "yifile_key2"
    assert old.fileSize == 0
    assert old.downloadStep.url == ""
    assert old.downloadStep.receivedBytes == 0
    assert old.linkStep.status == TaskStatus.WAITING
    assert [type(step) for step in old.steps] == [YifileLinkStep, HttpTaskStep]


async def test_relink_unresolved_share_rejected_when_progress_made(features, downloadFolder):
    old = await features.parse(
        TaskOptions(url=f"https://www.yifile.com/f/key1#{PASS}", outputFolder=downloadFolder))
    old.downloadStep.receivedBytes = 42
    new = await features.parse(
        TaskOptions(url="https://www.yifile.com/f/key2#new-pass", outputFolder=downloadFolder))

    with pytest.raises(TaskError):
        old.relink(new)
