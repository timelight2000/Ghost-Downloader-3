from __future__ import annotations

"""YiFile 验证码提取的浏览器路径（CDP 直驱系统 Edge/Chrome，零新增依赖）。

背景：yifile.com 的 zone 开启 Cloudflare managed challenge，验证码 ajax 属敏感端点，
需要 CF bot 信任（浏览器加载页面时 JS 静默解挑战得到 cf_clearance，绑 TLS 指纹+IP）。
curl/wreq 无法解 JS 挑战，提交正确码也返回 NO|1，故验证码分享改走真实浏览器；
无验证码分享仍走 curl 快速路径（见 extract.extract）。

流程（原型已验证）：加载分享页（等 cf_clearance）→ 点"点击下载"#A1 → 点"普通下载"
#free-start → 30 秒倒计时 → 验证码图（CDP 网络事件捕获页面实际收到的字节）→
模板 OCR（captcha_ocr.recognizeCaptcha，模板优先）→ 填框提交（页面自带 JS 发 ajax，
会话/CSRF 由浏览器维护）→ 监听 ajax 响应，NO|1 换图重试，true| 解析直链。

实现说明：不走 Playwright，直接对浏览器 --remote-debugging-port 的 CDP websocket
说话（websockets 已是 app 依赖，Nuitka 打包无新二进制资产）。协议面很窄：
Page/Network/Runtime 三个域，命令-事件均为线性流程。

降级：目标机器无 Chromium 系浏览器或启动失败时抛 ExtractError("browser")，
调用方回退 curl 路径（保持旧行为）。
"""

import asyncio
import base64
import json
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib import request as urlrequest

from loguru import logger
from websockets.asyncio.client import connect as ws_connect

from .captcha_ocr import recognizeCaptcha
from .extract import (
    ExtractError, ExtractResult, extractLink, parseSharePage, parseShareUrl,
)

# 各阶段超时（秒）：CF 挑战解决、按钮出现、倒计时+验证码就绪、单轮验证码（图+提交+响应）
# 单轮给 45 秒：首次提交 POST 可能触发 CF 对敏感端点的附加校验（实测首个响应可延迟
# 数十秒或丢失，后续请求正常），15 秒会误判"未收到响应"白白烧掉一次尝试
CF_TIMEOUT = 20
BUTTON_TIMEOUT = 15
CAPTCHA_READY_TIMEOUT = 65
ATTEMPT_TIMEOUT = 45
MAX_CAPTCHA_ATTEMPTS = 3
BROWSER_START_TIMEOUT = 20


class _CdpError(Exception):
    """CDP 命令返回错误。"""


class CdpPage:
    """页面级 CDP 会话：命令按 id 多路复用，事件按 method 分发给回调。"""

    def __init__(self, ws) -> None:
        self._ws = ws
        self._nextId = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._handlers: dict[str, list] = {}
        self._pump = asyncio.create_task(self._pumpLoop())

    async def _pumpLoop(self) -> None:
        try:
            async for raw in self._ws:
                msg = json.loads(raw)
                mid = msg.get("id")
                if mid is not None and mid in self._pending:
                    fut = self._pending.pop(mid)
                    if fut.done():
                        continue
                    if "error" in msg:
                        fut.set_exception(_CdpError(str(msg["error"].get("message", msg["error"]))))
                    else:
                        fut.set_result(msg.get("result") or {})
                elif "method" in msg:
                    for h in self._handlers.get(msg["method"], ()):
                        try:
                            h(msg.get("params") or {})
                        except Exception:
                            logger.opt(exception=True).warning("CDP 事件处理失败: {}", msg.get("method"))
        except Exception:
            for fut in self._pending.values():
                if not fut.done():
                    fut.cancel()

    async def send(self, method: str, params: dict | None = None, timeout: float = 30.0) -> dict:
        self._nextId += 1
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[self._nextId] = fut
        await self._ws.send(json.dumps({"id": self._nextId, "method": method,
                                        "params": params or {}}))
        try:
            return await asyncio.wait_for(fut, timeout)
        except (asyncio.TimeoutError, _CdpError):
            self._pending.pop(self._nextId, None)
            raise

    def on(self, method: str, handler) -> None:
        self._handlers.setdefault(method, []).append(handler)

    async def evaluate(self, expression: str, timeout: float = 10.0) -> object:
        res = await self.send("Runtime.evaluate",
                              {"expression": expression, "returnByValue": True,
                               "awaitPromise": True}, timeout=timeout)
        if res.get("exceptionDetails"):
            return None
        return (res.get("result") or {}).get("value")

    async def close(self) -> None:
        self._pump.cancel()
        try:
            await self._ws.close()
        except Exception:
            pass


def findBrowser() -> str | None:
    """找系统 Chromium 系浏览器（Edge 优先，Chrome 次之）。找不到返回 None。"""
    if sys.platform == "win32":
        import os
        local = os.environ.get("LOCALAPPDATA", "")
        cands = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ]
        if local:
            cands.append(str(Path(local) / "Google/Chrome/Application/chrome.exe"))
            cands.append(str(Path(local) / "Microsoft/Edge/Application/msedge.exe"))
    elif sys.platform == "darwin":
        cands = [
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ]
    else:
        cands = [p for p in (
            shutil.which(n) for n in
            ("microsoft-edge", "google-chrome", "google-chrome-stable",
             "chromium-browser", "chromium")) if p]
    for c in cands:
        if c and Path(c).exists():
            return c
    return None


async def _launchBrowser(exe: str, profileDir: str) -> tuple[subprocess.Popen, str]:
    """启动浏览器（--remote-debugging-port=0 随机端口），返回 (进程, 页面 ws 地址)。"""
    cmd = [exe, "--remote-debugging-port=0", f"--user-data-dir={profileDir}",
           "--no-first-run", "--no-default-browser-check",
           "--disable-blink-features=AutomationControlled",
           "--window-size=1280,800", "about:blank"]
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE, stdout=subprocess.DEVNULL)
    loop = asyncio.get_running_loop()
    lines: asyncio.Queue = asyncio.Queue()

    def reader() -> None:
        try:
            for line in proc.stderr:
                s = line.decode("utf-8", "replace").strip()
                loop.call_soon_threadsafe(lines.put_nowait, s)
        except (ValueError, OSError):
            pass
        finally:
            loop.call_soon_threadsafe(lines.put_nowait, None)

    threading.Thread(target=reader, daemon=True).start()
    wsUrl = ""
    deadline = time.time() + BROWSER_START_TIMEOUT
    while time.time() < deadline:
        try:
            line = await asyncio.wait_for(lines.get(), timeout=0.5)
        except asyncio.TimeoutError:
            if proc.poll() is not None:
                proc.kill()
                raise ExtractError("browser", "浏览器进程启动后立刻退出，请检查 Edge/Chrome 安装")
            continue
        if line.startswith("DevTools listening on "):
            wsUrl = line[len("DevTools listening on "):].strip()
            break
    if not wsUrl:
        proc.kill()
        raise ExtractError("browser", f"浏览器 {Path(exe).name} {BROWSER_START_TIMEOUT}s 内未就绪")
    # 从 browser 级 ws 地址取 host:port（ws://127.0.0.1:<port>/devtools/browser/<id>）
    hostport = wsUrl.split("//", 1)[1].split("/", 1)[0]
    # 找 about:blank 页面的页面级 ws（页面级直连，免去 Target 会话扁平化）
    deadline = time.time() + 10
    pageWs = ""
    while time.time() < deadline:
        try:
            with urlrequest.urlopen(f"http://{hostport}/json/list", timeout=5) as r:
                targets = json.loads(r.read().decode("utf-8"))
            for t in targets:
                if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                    pageWs = t["webSocketDebuggerUrl"]
                    break
            if pageWs:
                break
        except Exception:
            pass
        await asyncio.sleep(0.3)
    if not pageWs:
        proc.kill()
        raise ExtractError("browser", "未找到浏览器调试页面目标")
    return proc, pageWs


async def _setCookies(page: CdpPage, cookie: str) -> None:
    for part in cookie.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, _, value = part.partition("=")
        name, value = name.strip(), value.strip()
        if not name:
            continue
        try:
            await page.send("Network.setCookie",
                            {"name": name, "value": value,
                             "domain": ".yifile.com", "path": "/"})
        except _CdpError as e:
            logger.warning("YiFile 浏览器注入 cookie {} 失败: {!r}", name, e)


async def _waitCond(pred, what: str, timeout: float, heartbeat: float = 5.0) -> bool:
    """轮询条件（同步或异步谓词），超时返回 False。"""
    deadline = time.time() + timeout
    last = time.time()
    while time.time() < deadline:
        try:
            result = pred()
            if asyncio.iscoroutine(result):
                result = await result
            if result:
                return True
        except Exception:
            logger.opt(exception=True).warning("等待 {} 时探测异常", what)
        if time.time() - last >= heartbeat:
            logger.info("YiFile 浏览器提取等待中: {}（余 {}s）", what,
                        int(deadline - time.time()))
            last = time.time()
        await asyncio.sleep(0.8)
    return False


async def extractWithBrowser(shareUrl: str, cookie: str, password: str) -> ExtractResult:
    """浏览器路径提取直链。失败抛 ExtractError：
    browser  无浏览器/启动/CDP/CF 挑战失败（调用方可回退 curl）
    captcha  验证码 3 次未通过
    other    页面结构变化等
    """
    parsed = parseShareUrl(shareUrl)
    if parsed is None:
        raise ExtractError("other", "不是 YiFile 分享链接")
    key = parsed[0]

    exe = findBrowser()
    if exe is None:
        raise ExtractError("browser", "系统未找到 Edge/Chrome，无法完成验证码提取")
    profileDir = tempfile.mkdtemp(prefix="yifile_cdp_")
    proc: subprocess.Popen | None = None
    page: CdpPage | None = None
    try:
        logger.info("YiFile 浏览器提取: {} (key={})", Path(exe).name, key)
        proc, pageWs = await _launchBrowser(exe, profileDir)
        ws = await ws_connect(pageWs, max_size=64 * 1024 * 1024)
        page = CdpPage(ws)
        await page.send("Network.enable")
        await page.send("Page.enable")
        await page.send("Runtime.enable")

        # 捕获两类响应体：imgcode（OCR 用）、ajax.php 提交响应（true|/NO|）。
        # 分享页正文不走网络捕获：主文档提交后浏览器丢弃网络缓冲，
        # Network.getResponseBody 取不到，改在挑战通过后直接读已提交的 DOM。
        # 按 requestId→类型 分流。
        imgcode: list[bytes] = []
        ajax: list[str] = []
        pendingBody: dict[str, str] = {}  # requestId -> "imgcode"|"ajax"

        def onResponseReceived(p: dict) -> None:
            url = ((p.get("response") or {}).get("url") or "")
            rid = p.get("requestId", "")
            if not url or not rid:
                return
            if "imgcode" in url:
                pendingBody[rid] = "imgcode"
            elif "ajax.php" in url:
                pendingBody[rid] = "ajax"

        def onLoadingFinished(p: dict) -> None:
            rid = p.get("requestId", "")
            kind = pendingBody.pop(rid, None)
            if kind is None:
                return
            asyncio.create_task(_fetchBody(page, rid, kind, imgcode, ajax))

        page.on("Network.responseReceived", onResponseReceived)
        page.on("Network.loadingFinished", onLoadingFinished)

        await _setCookies(page, cookie)
        await page.send("Page.navigate", {"url": shareUrl})

        # CF managed challenge：等 cf_clearance 出现（浏览器 JS 自动解，通常 ~5s）
        async def hasClearance() -> bool:
            res = await page.send("Network.getAllCookies")
            return any(c.get("name") == "cf_clearance" and "yifile.com" in c.get("domain", "")
                       for c in res.get("cookies", []))

        if not await _waitCond(hasClearance, "Cloudflare 挑战通过（cf_clearance）", CF_TIMEOUT):
            raise ExtractError("browser", "Cloudflare 挑战未在 20 秒内通过，请稍后重试")

        # 分享页元数据：等 data-key 出现（页面已提交），读已提交的 DOM
        # （点击按钮之前读，避免 JS 改动页面后影响解析）
        async def sharePageReady() -> bool:
            return bool(await page.evaluate("!!document.querySelector('[data-key]')"))

        if not await _waitCond(sharePageReady, "分享页正文（data-key）", 20):
            raise ExtractError("other", "浏览器中未出现分享页 data-key（挑战未通过或结构已变化）")
        dom = await page.evaluate("document.documentElement.outerHTML")
        if not dom:
            raise ExtractError("other", "浏览器未取到分享页正文")
        info = parseSharePage(dom)

        # 点"点击下载" #A1
        if not await _waitCond(
                lambda: page.evaluate("!!document.querySelector('#A1')"),
                "下载按钮 #A1", BUTTON_TIMEOUT):
            raise ExtractError("other", "页面未出现下载按钮（结构可能已变化）")
        await page.evaluate("document.querySelector('#A1').click()")
        # 点"普通下载" #free-start（触发 30 秒倒计时）
        if not await _waitCond(
                lambda: page.evaluate(
                    "!!(function(){const e=document.querySelector('#free-start');"
                    "return e&&e.offsetParent!==null;})()"),
                "普通下载按钮 #free-start", BUTTON_TIMEOUT):
            raise ExtractError("other", "未出现'普通下载'按钮（页面结构可能已变化）")
        await page.evaluate("document.querySelector('#free-start').click()")

        # 等倒计时结束 + 验证码表单就绪（输入框可见）
        async def captchaInputVisible() -> bool:
            return bool(await page.evaluate(
                "!!(function(){const i=document.querySelector(\"input[name='verycode']\");"
                "return i&&i.offsetParent!==null;})()"))

        if not await _waitCond(captchaInputVisible, "验证码输入框（30 秒倒计时）",
                               CAPTCHA_READY_TIMEOUT, heartbeat=10.0):
            raise ExtractError("other", "倒计时结束后未出现验证码输入框（结构可能已变化）")

        base = ""
        for attempt in range(1, MAX_CAPTCHA_ATTEMPTS + 1):
            # 取页面实际收到的最新验证码图
            if not await _waitCond(lambda: _nonempty(imgcode), "验证码图", 12):
                raise ExtractError("captcha", "未取到验证码图片")
            png = imgcode[-1]
            code, confident = recognizeCaptcha(png)
            logger.info("YiFile 浏览器提取 验证码 OCR: {}{}", code,
                        "" if confident else " (低置信)")
            if not code:
                logger.warning("YiFile 浏览器提取 OCR 无结果 ({}/{})，等待新图", attempt,
                               MAX_CAPTCHA_ATTEMPTS)
                before = len(imgcode)
                await page.evaluate(
                    "(function(){const b=document.querySelector('#captcha-refresh');"
                    "if(b)b.click();})()")
                if not await _waitCond(lambda: len(imgcode) > before, "新验证码图", 12):
                    if attempt == MAX_CAPTCHA_ATTEMPTS:
                        raise ExtractError("captcha", "验证码自动识别失败（OCR 未识别出结果），请稍后重试")
                continue
            # 模拟人工"看图再敲字"节奏
            await asyncio.sleep(random.uniform(2.0, 5.0))
            # 填值+点击在同一次 JS 执行内完成：设值→校验→点击之间不留 CDP 间隔。
            # 曾出现两步分开时提交瞬间 required 框为空（被原生校验拦下、不发 POST），
            # 页面 JS 未清值（已核查），间隔内状态变化不可控，故合并并回读校验
            submitExpr = (
                "(function(){const f=document.querySelector('#free-form');"
                "if(!f)return JSON.stringify({error:'no-form'});"
                "const v=f.elements.namedItem('verycode');"
                "if(!v)return JSON.stringify({error:'no-input'});"
                "v.value=" + json.dumps(code) + ";"
                "v.dispatchEvent(new Event('input',{bubbles:true}));"
                "if(!v.value)return JSON.stringify({error:'set-failed'});"
                "const bs=Array.from(f.querySelectorAll('button'));"
                "const b=bs.find(x=>/验证|verify/i.test(x.textContent||''))||"
                "f.querySelector('button[type=submit]')||bs[0];"
                "if(!b)return JSON.stringify({error:'no-button'});"
                "b.click();"
                "return JSON.stringify({ok:true,valueAtClick:v.value});})()")
            submitInfo = await page.evaluate(submitExpr)
            if '"ok":true' not in str(submitInfo):
                logger.warning("YiFile 浏览器提取 填值/点击未成功 ({}/{}): {}，重试一次",
                               attempt, MAX_CAPTCHA_ATTEMPTS, str(submitInfo)[:120])
                await asyncio.sleep(1.0)
                submitInfo = await page.evaluate(submitExpr)
                if '"ok":true' not in str(submitInfo):
                    logger.warning("YiFile 浏览器提取 重试仍未成功: {}", str(submitInfo)[:120])
            beforeAjax = len(ajax)
            if not await _waitCond(lambda: len(ajax) > beforeAjax, "ajax 响应", ATTEMPT_TIMEOUT):
                logger.warning("YiFile 浏览器提取 验证码提交后未收到响应 ({}/{}) 页面反馈={}", attempt,
                               MAX_CAPTCHA_ATTEMPTS, await page.evaluate(
                                   "(document.getElementById('sharing-feedback')||{}).textContent||null"))
                if attempt == MAX_CAPTCHA_ATTEMPTS:
                    raise ExtractError("captcha", "验证码提交后未收到响应，请稍后重试")
                # 换图后重试（未收到响应时页面未必已自动换图）
                before = len(imgcode)
                await page.evaluate(
                    "(function(){const b=document.querySelector('#captcha-refresh');"
                    "if(b)b.click();})()")
                await _waitCond(lambda: len(imgcode) > before, "新验证码图", 12)
                continue
            text = ajax[-1].strip()
            if text.startswith("true|"):
                base = text[5:]
                logger.info("YiFile 浏览器提取 验证码通过（第 {} 次）", attempt)
                break
            logger.warning("YiFile 浏览器提取 验证码未通过 ({}/{}): {!r}", attempt,
                           MAX_CAPTCHA_ATTEMPTS, text[:50])
            if attempt == MAX_CAPTCHA_ATTEMPTS:
                raise ExtractError("captcha",
                                   "验证码未通过（浏览器路径 3 次失败），请稍后重试")
            # 换新图：显式点刷新（页面不一定自动换），等下一张
            before = len(imgcode)
            await page.evaluate(
                "(function(){const b=document.querySelector('#captcha-refresh');"
                "if(b)b.click();})()")
            await _waitCond(lambda: len(imgcode) > before, "新验证码图", 12)

        dl3 = extractLink(base)
        name = info["name"] or f"yifile_{key}"
        return ExtractResult(dl3=dl3, name=name, size=info["size"],
                             encrypted=info["encrypted"], password=password)
    finally:
        if page is not None:
            await page.close()
        if proc is not None:
            try:
                proc.terminate()
                await asyncio.wait_for(asyncio.to_thread(proc.wait), timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        shutil.rmtree(profileDir, ignore_errors=True)


def _nonempty(items: list) -> bool:
    return bool(items)


async def _fetchBody(page: CdpPage, rid: str, kind: str, imgcode: list, ajax: list) -> None:
    """loadingFinished 后取响应体并按类型分流（imgcode/ajax）。"""
    try:
        res = await page.send("Network.getResponseBody", {"requestId": rid})
    except Exception:
        return
    raw = res.get("body") or ""
    if not raw:
        return
    try:
        # base64Encoded=false 时 body 是原始文本（如 ajax 的 true|/NO| 纯文本），
        # 按 base64 解会失败/解出垃圾
        body = base64.b64decode(raw) if res.get("base64Encoded", True) \
            else raw.encode("utf-8")
    except Exception:
        return
    if kind == "imgcode":
        if body.startswith(b"\x89PNG"):  # 被挑战时该端点返回非 PNG，跳过
            imgcode.append(body)
    elif kind == "ajax":
        ajax.append(body.decode("utf-8", "replace"))
