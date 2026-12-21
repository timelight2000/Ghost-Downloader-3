from __future__ import annotations

import asyncio
import os
import random
import re
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlencode, urlparse

from loguru import logger

from app.config.cfg import YIFILE_UA
from http_pack.proxy_pool import getProxyPool, maskProxyUrl
from .captcha_ocr import recognizeCaptcha

YIFILE_ORIGIN = "https://www.yifile.com"
YIFILE_SHARE_RE = re.compile(r"(?:https?://)?(?:www\.)?yifile\.com/f/([A-Za-z0-9_-]+)")
# 直连时验证码最多试 3 次（OCR 换图重试）；池出口只试 1 次——
# yifile 对标记 IP 的提交一律拒（NO|1，正确码也拒），重试只烧该出口配额，
# 失败应换出口（参考项目实测结论）
MAX_CAPTCHA_ATTEMPTS = 3
# 分享页/验证码/下载确认走 curl 子进程 + cookie jar（-b/-c 同一文件读写）：
# yifile 每次访问分享页都重发 yifile_session（Set-Cookie），data-csrf 绑在该会话上，
# 后续 ajax POST 必须带回分享页回种的新会话，否则被 CSRF 检查拦（403 csrf_failed）。
# 固定 cookie 头无法跟随会话轮换，必须用 jar 持久化（与参考工具链一致）。
# 直链下载仍走 wreq（CDN 对 curl 与 wreq 一视同仁，且下载需要 app 的代理池能力）。
REQUEST_TIMEOUT = 30


class ExtractError(Exception):
    """提取失败。reason:
    invalid   分享链接无效/过期/文件不存在（重试无意义）
    cookie    cookie 失效，需浏览器更新后重试
    network   网络/超时错误（可重试）
    captcha   验证码连续失败（出口 IP 可能被标记 / OCR 识别不出）
    other     其他（页面结构变化等）
    """

    def __init__(self, reason: str, msg: str = ""):
        super().__init__(msg or reason)
        self.reason = reason
        self.msg = msg or reason


@dataclass(frozen=True)
class ExtractResult:
    dl3: str          # 直链（dl3.yifile.com 或 down-v2.php 代理形式）
    name: str         # 明文文件名
    size: int         # 页面显示大小（字节），0=未知
    encrypted: bool   # 文件是否加密（data-encrypted）
    password: str     # 分享密码（可空）


def parseShareUrl(url: str) -> tuple[str, str] | None:
    """返回 (file_key, password)；非 yifile 分享链接返回 None。"""
    url = url.strip()
    m = YIFILE_SHARE_RE.search(url)
    if not m:
        return None
    key = unquote(m.group(1))
    password = unquote(url.split("#", 1)[1]) if "#" in url else ""
    return key, password


def parseSharePage(html: str) -> dict:
    """返回 key/csrf/encrypted/name/size/hasCaptcha；结构异常抛 ExtractError。"""
    info = {"key": "", "csrf": "", "encrypted": False, "name": "", "size": 0, "hasCaptcha": False}
    m = re.search(r'data-key="([^"]+)"', html)
    if not m:
        raise ExtractError("other", "页面结构异常：未找到 data-key")
    info["key"] = m.group(1)
    m = re.search(r'data-csrf="([^"]+)"', html)
    if m:
        info["csrf"] = m.group(1)
    info["encrypted"] = 'data-encrypted="1"' in html
    m = re.search(r'id="FileName"[^>]*>\s*([^<]+?)\s*<', html)
    if m:
        info["name"] = m.group(1).strip()
    m = re.search(r'id="FileSize"[^>]*>\s*([^<]+?)\s*<', html)
    if m:
        info["size"] = _parseSize(m.group(1))
    info["hasCaptcha"] = 'id="free-form"' in html
    return info


def extractLink(base: str) -> str:
    """从 ajax 响应 base 里取出可下载的直链。"""
    base = base.strip()
    if "#" in base:
        frag = base.split("#", 1)[1]
        m = re.search(r"(?:^|&)url=([^&]+)", frag)
        if m:
            return unquote(m.group(1))
    if base.startswith("http"):
        return base
    return YIFILE_ORIGIN + base


def _parseSize(text: str) -> int:
    m = re.search(r"([\d.]+)\s*([KMGkmg]?)\b", text or "")
    if not m:
        return 0
    v = float(m.group(1))
    unit = m.group(2).upper()
    return int(v * {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}[unit])


def _findCurl() -> str:
    path = shutil.which("curl") or (shutil.which("curl.exe") if sys.platform == "win32" else None)
    if not path:
        raise ExtractError("other", "本机未找到 curl，无法请求 YiFile 分享页")
    return path


def _jarFromCookie(cookie: str, jarPath: str) -> None:
    """把 cookie 头串（name=value; ...）写成 Netscape cookie jar 文件。

    后续 curl -b/-c 同一 jar 读写，分享页回种的新会话（yifile_session）
    会被保留，供验证码与 ajax POST 使用（CSRF 会话绑定）。"""
    lines = ["# Netscape HTTP Cookie File"]
    for part in (cookie or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, _, value = part.partition("=")
        name, value = name.strip(), value.strip()
        if name:
            lines.append(f".yifile.com\tTRUE\t/\tTRUE\t0\t{name}\t{value}")
    with open(jarPath, "w", encoding="ascii", errors="replace") as f:
        f.write("\n".join(lines) + "\n")


def _makeJar(cookie: str) -> str:
    """创建临时 cookie jar 文件（每次提取独立，避免并发任务串会话）。"""
    fd, jar = tempfile.mkstemp(prefix="yifile_jar_", suffix=".txt")
    os.close(fd)
    _jarFromCookie(cookie, jar)
    return jar


async def _request(jar: str, url: str, referer: str | None = None,
                   csrfToken: str | None = None, data: str | None = None,
                   proxy: str | None = None, fast: bool = False) -> tuple[int, bytes]:
    """curl 子进程请求，返回 (状态码, 正文)。curl 自身失败返回 (0, b"")。

    正文写临时文件（-o）、状态码取 -w %{http_code}（最终响应状态）：
    走 HTTP 代理时 CONNECT 握手响应（HTTP/1.1 200 Connection established）
    也会进 stdout，用 -D - 按首个 \\r\\n\\r\\n 切分头/体会错把 CONNECT 块
    当正文头（状态码误报、正文带前缀）；-w 始终给源站最终状态码。
    fast=True（池出口探测用）：短超时快速判死活，死出口 4s 内出局。"""
    connect_timeout, max_time = (4, 12) if fast else (15, REQUEST_TIMEOUT)
    fd, bodyFile = tempfile.mkstemp(prefix="yifile_body_", suffix=".bin")
    os.close(fd)
    cmd = [_findCurl(), "-s", "--connect-timeout", str(connect_timeout),
           "--max-time", str(max_time), "-A", YIFILE_UA,
           "-o", bodyFile, "-w", "%{http_code}"]
    if proxy:
        cmd += ["--proxy", proxy]
    if sys.platform == "win32":
        # curl 在 Windows 上默认校验证书吊销（CRL），yifile 链路的吊销检查偶发超时
        cmd.append("--ssl-no-revoke")
    cmd += ["-b", jar, "-c", jar]
    if referer:
        cmd += ["-H", f"Referer: {referer}"]
    if csrfToken:
        cmd += ["-H", f"X-CSRF-Token: {csrfToken}"]
    if data is not None:
        cmd += ["-X", "POST", "--data", data]
    cmd.append(url)

    status, body = 0, b""
    try:
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except OSError as e:
            raise ExtractError("network", f"请求失败: {e!r}") from e
        try:
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=max_time + 15)
        except asyncio.TimeoutError:
            process.kill()
            raise ExtractError("network", "请求超时") from None
        if process.returncode == 0:
            # curl 成功：-w 给最终状态码（000=无响应），正文在临时文件里
            code = (stdout or b"").decode("ascii", "replace").strip()
            status = int(code) if code.isdigit() else 0
            try:
                with open(bodyFile, "rb") as f:
                    body = f.read()
            except OSError:
                body = b""
    finally:
        try:
            os.remove(bodyFile)
        except OSError:
            pass
    return status, body


async def getSharePage(jar: str, key: str, proxy: str | None = None,
                       fast: bool = False) -> str:
    """获取分享页。fast=True 用于池出口探测：短超时、不重试（死出口快速出局），
    成功时的正文可直接用，无需二次请求。"""
    status, body = 0, b""
    for _ in range(1 if fast else 3):  # 弱网络正文易空，同出口重试
        status, body = await _request(jar, f"{YIFILE_ORIGIN}/f/{key}",
                                      proxy=proxy, fast=fast)
        if status == 200 and b"data-key" in body:
            break
        await asyncio.sleep(0.5)
    html = body.decode("utf-8", "replace")
    if status == 404 or re.search(r"链接已失效|文件不存在|分享已取消|已删除", html):
        raise ExtractError("invalid", "分享链接无效或已失效")
    if not html:
        raise ExtractError("network", f"分享页获取失败（HTTP {status}，重试 3 次）")
    if "login" in html.lower() and "free-form" not in html and 'id="FileName"' not in html:
        raise ExtractError("cookie", "cookie 可能已失效（页面要求登录）")
    return html


async def getCaptcha(jar: str, key: str, proxy: str | None = None) -> bytes:
    t = str(int(time.time() * 1000))
    status = 0
    for _ in range(3):
        status, body = await _request(
            jar,
            f"{YIFILE_ORIGIN}/includes/imgcode.inc.php?verycode_type=2&t={t}",
            referer=f"{YIFILE_ORIGIN}/f/{key}",
            proxy=proxy,
        )
        i = body.find(b"\x89PNG")  # 允许正文前带垃圾（代理双重封装）
        if i >= 0:
            j = body.find(b"IEND", i)
            return body[i:j + 8] if j >= 0 else body[i:]
        await asyncio.sleep(0.5)
    raise ExtractError("captcha", f"验证码图片获取失败（HTTP {status}，重试 3 次）")


async def postDownload(jar: str, info: dict, verycode: str,
                       proxy: str | None = None) -> str:
    data = urlencode({"action": "yifile_down", "file_key": info["key"],
                      "csrf": info["csrf"], "verycode": verycode})
    status, body = await _request(
        jar, f"{YIFILE_ORIGIN}/ajax.php",
        referer=f"{YIFILE_ORIGIN}/f/{info['key']}",
        csrfToken=info["csrf"],
        data=data,
        proxy=proxy,
    )
    text = body.decode("utf-8", "replace").strip()
    if status != 200:
        logger.warning("YiFile ajax POST 非 200: HTTP {} 正文前 120: {!r}", status, text[:120])
    if status == 401 or "请先登录" in text or "login" in text.lower():
        raise ExtractError("cookie", "cookie 已失效，请在浏览器更新后重试")
    # 劣质代理可能给正文加前缀（双重封装等），从标记处截取
    if not text.startswith(("true|", "NO|")):
        m = re.search(r"(?:^|\n)(true\||NO\|)", text)
        if m:
            text = text[m.start(1):]
    return text


async def extract(shareUrl: str, cookie: str) -> ExtractResult:
    """主入口。验证码全程由本地 OCR 自动识别，不做人工输入。
    无需验证码的分享直接跳过该步。

    验证码分享走真实浏览器（browser_extract）：yifile zone 开启 Cloudflare
    managed challenge，提交验证码需 CF bot 信任——只有解了 JS 挑战的真实浏览器
    能通过，curl/wreq 提交正确码也返回 NO|1（实测对照）。浏览器不可用（系统
    无 Chromium 系浏览器/启动失败/CF 挑战未过）时回退原 curl 流程（保持旧行为）。

    代理池开启时提取走池出口：分享页/直链读取经出口 IP；验证码分享由出口取到
    分享页判定后转浏览器路径（CF 挑战在本机 IP 解，cf_clearance 绑浏览器
    TLS 指纹，不经池出口）。死出口（网络失败）标黑后顺延下一个；验证码失败
    （出口 IP 被标记）不标黑，因为该标记不影响直链下载（每个出口最多试一次：
    已试出口进 exclude 集不再被抽取）。
    池开启且出口全部失败时直接报错，不回退本机直连；池关闭时走本机直连。"""
    parsed = parseShareUrl(shareUrl)
    if parsed is None:
        raise ExtractError("other", "不是 YiFile 分享链接")
    key, password = parsed

    # 浏览器路径状态：验证码分享的浏览器路径在本机执行（CF 挑战用本机 IP 解，
    # 与池出口无关），一旦失败，换出口重试同样无意义——首个出口失败即闩锁，
    # 后续出口直接走 curl 流程（保持旧行为）
    browserState = {"available": True}

    pool = getProxyPool()
    if pool is not None:
        tried: set = set()
        lastError: ExtractError | None = None
        while True:
            entry = pool.try_acquire() if not tried else pool.try_acquire_next(frozenset(tried))
            if entry is None:
                break
            tried.add(entry)
            try:
                result = await _extractOnce(key, password, cookie, entry.url, browserState)
            except ExtractError as e:
                # invalid/cookie 换出口无意义：中立归还后抛出
                if e.reason not in ("network", "captcha"):
                    pool.release(entry, None)
                    raise
                # 网络失败 = 死/不稳出口：标黑（对直链下载同样无用）。
                # 验证码失败 = 出口可用，只是其 IP 被 YiFile 针对验证码标记（正确码也 NO|1）：
                # 这种标记不影响直链下载，故不标黑，避免把仍可用的下载出口误移出池；
                # 本次提取内 tried 集已保证同一出口不重试。
                if e.reason == "network":
                    pool.release(entry, False)
                else:
                    pool.release(entry, None)
                lastError = e
                logger.warning("YiFile 提取经代理出口失败 ({}, {}): {}，换下一个出口",
                               e.reason, maskProxyUrl(entry.url), e.msg)
                continue
            except BaseException:
                pool.release(entry, None)
                raise
            pool.release(entry, True)
            return result
        # 池开启时不回退本机直连（本机 IP 同样被 YiFile 标记，直连只浪费尝试）；
        # 标黑出口 30 分钟后自动恢复，稍后重试即可
        if lastError is None:
            raise ExtractError("other", "代理池无可用出口，请检查 proxy.txt")
        raise ExtractError("other",
                           f"代理池 {len(tried)} 个出口全部失败（{lastError.msg}），不回退本机直连，请稍后重试")
    return await _extractOnce(key, password, cookie, None, browserState)


async def _extractOnce(key: str, password: str, cookie: str,
                       proxy: str | None, browserState: dict | None = None) -> ExtractResult:
    """单出口提取：分享页 → 直链。
    主分支（无验证码分享：VIP/credit/免验证）：页面已带直链，一次取页即成，不碰浏览器。
    验证码分享：真实浏览器过 CF + 模板 OCR；浏览器不可用时回退旧 curl 流程（保持旧行为）。
    每次出口独立 cookie jar（会话/CSRF 绑在出口 IP 上，不能跨出口复用）。
    browserState：调用级共享的浏览器路径状态；浏览器路径失败后置 available=False，
    同一提取内的后续出口不再重试浏览器（它在本机执行，与出口无关）。"""
    jar = _makeJar(cookie)
    try:
        if proxy is not None:
            # 出口探测 = 直接取分享页（流程真实第一请求，短超时 1 次）：
            # 死出口快速出局，成功正文直接用。首页预探是替代指标，慢出口会被
            # 误杀（实测有出口首页 8s 超时但分享页 30s 内 200），不再单独做
            html = await getSharePage(jar, key, proxy, fast=True)
        else:
            html = await getSharePage(jar, key, proxy)
        info = parseSharePage(html)

        if not info["hasCaptcha"]:
            # 主分支（无验证码分享）：页面上已带直链，无需浏览器
            m = re.search(r'href="([^"]*(?:dl3\.yifile\.com|/down(?:-v2)?\.html)[^"]*)"', html)
            if not m:
                raise ExtractError("other", "页面既无验证码表单也无现成下载链接（结构可能已变化）")
            base = m.group(1)
        else:
            # 验证码分享走真实浏览器：yifile zone 开启 Cloudflare managed
            # challenge，提交验证码需 CF bot 信任（只有解了 JS 挑战的浏览器
            # 能通过，curl 提交正确码也 NO|1，实测对照）。浏览器不可用
            # （browser 类失败）时回退旧 curl 流程，保持旧行为
            if browserState is None:
                browserState = {"available": True}
            if browserState["available"]:
                from .browser_extract import extractWithBrowser
                sharePageUrl = f"{YIFILE_ORIGIN}/f/{key}"
                if password:
                    sharePageUrl += f"#{quote(password, safe='')}"
                try:
                    return await extractWithBrowser(sharePageUrl, cookie, password)
                except ExtractError as e:
                    browserState["available"] = False
                    if e.reason != "browser":
                        # 浏览器已走完验证码流程（3 次未通过/OCR 无果等）：
                        # 回退 curl 必 NO|1（无 CF 信任），重试无意义
                        raise
                    logger.info("YiFile 浏览器提取不可用（{}），回退 curl 流程", e.msg)
            base = await _curlCaptchaLink(jar, key, info, proxy)

        dl3 = extractLink(base)
        name = info["name"] or unquote(urlparse(dl3).path.split("/")[-1]) or f"yifile_{key}"
        return ExtractResult(dl3=dl3, name=name, size=info["size"],
                             encrypted=info["encrypted"], password=password)
    finally:
        try:
            os.remove(jar)
        except OSError:
            pass


async def _curlCaptchaLink(jar: str, key: str, info: dict,
                           proxy: str | None) -> str:
    """验证码回退流程（仅浏览器路径不可用时到达）：curl 取图 + 本地 OCR 提交，
    返回直链 base。当前 CF 现实下通常仍 NO|1（无 bot 信任），保留以维持旧行为。
    池出口只试 1 次：被标记出口提交正确码也 NO|1，重试只烧该出口配额（参考
    项目实测结论）；直连保留 3 次（OCR 换图重试）。"""
    attempts = 1 if proxy is not None else MAX_CAPTCHA_ATTEMPTS
    for attempt in range(1, attempts + 1):
        png = await getCaptcha(jar, key, proxy)
        code, confident = recognizeCaptcha(png)
        if not code:
            # OCR 无果：换一张新图再试（池出口 attempts=1，直接换出口）
            logger.warning("YiFile 验证码 OCR 未出结果 ({}/{})，换图重试", attempt, attempts)
            if attempt == attempts:
                raise ExtractError("captcha", "验证码自动识别失败（OCR 未识别出结果），请稍后重试")
            continue
        logger.info("YiFile 验证码 OCR 自动识别: {}{}", code, "" if confident else " (低置信)")
        # 模拟人工"看图再敲字"的节奏，总时长保持随机 2~5 秒（参考项目实测防限流手段）
        await asyncio.sleep(random.uniform(2.0, 5.0))
        text = await postDownload(jar, info, code.strip(), proxy)
        if text.startswith("true|"):
            logger.info("YiFile 验证码通过（第 {} 次）", attempt)
            return text[5:]
        logger.warning("YiFile 验证码未通过 ({}/{}), 响应: {!r}", attempt, attempts, text[:50])
        if attempt == attempts:
            raise ExtractError("captcha", "验证码未通过——该出口 IP 可能被 YiFile 限流，请稍后重试")
    raise ExtractError("captcha", "验证码未通过")
