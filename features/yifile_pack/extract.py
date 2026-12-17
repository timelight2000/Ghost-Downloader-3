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
from typing import Callable
from urllib.parse import unquote, urlencode, urlparse

from loguru import logger

from app.config.cfg import YIFILE_UA
from .captcha_ocr import recognizeCaptcha

YIFILE_ORIGIN = "https://www.yifile.com"
YIFILE_SHARE_RE = re.compile(r"(?:https?://)?(?:www\.)?yifile\.com/f/([A-Za-z0-9_-]+)")
# 每个出口 IP 的验证码提交只试 3 次；yifile 对标记 IP 的提交一律拒（NO|1），重试无意义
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
    aborted   用户放弃验证码
    captcha   验证码连续失败（出口 IP 可能被标记）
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
                   csrfToken: str | None = None, data: str | None = None) -> tuple[int, bytes]:
    """curl 子进程请求，返回 (状态码, 正文)。curl 自身失败返回 (0, b"")。"""
    cmd = [_findCurl(), "-s", "--connect-timeout", "15", "--max-time", str(REQUEST_TIMEOUT),
           "-A", YIFILE_UA]
    if sys.platform == "win32":
        # curl 在 Windows 上默认校验证书吊销（CRL），yifile 链路的吊销检查偶发超时
        cmd.append("--ssl-no-revoke")
    cmd += ["-b", jar, "-c", jar, "-D", "-"]
    if referer:
        cmd += ["-H", f"Referer: {referer}"]
    if csrfToken:
        cmd += ["-H", f"X-CSRF-Token: {csrfToken}"]
    if data is not None:
        cmd += ["-X", "POST", "--data", data]
    cmd.append(url)

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError as e:
        raise ExtractError("network", f"请求失败: {e!r}") from e
    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=REQUEST_TIMEOUT + 15)
    except asyncio.TimeoutError:
        process.kill()
        raise ExtractError("network", "请求超时") from None
    if process.returncode != 0:
        # curl 自身失败（SSL/连接/超时）时 stdout 可能是代理的桩响应，一律按失败处理
        return 0, b""

    raw = stdout or b""
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        sep = raw.find(b"\n\n")
    head_b, body = (raw[:sep], raw[sep + 4:]) if sep >= 0 else (b"", raw)
    m = re.match(r"HTTP/\S+\s+(\d+)", head_b.decode("utf-8", "replace"))
    return (int(m.group(1)) if m else 0), body


async def getSharePage(jar: str, key: str) -> str:
    status, body = 0, b""
    for _ in range(3):  # 弱网络正文易空，同出口重试
        status, body = await _request(jar, f"{YIFILE_ORIGIN}/f/{key}")
        if status == 200 and len(body) >= 512:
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


async def getCaptcha(jar: str, key: str) -> bytes:
    t = str(int(time.time() * 1000))
    status = 0
    for _ in range(3):
        status, body = await _request(
            jar,
            f"{YIFILE_ORIGIN}/includes/imgcode.inc.php?verycode_type=2&t={t}",
            referer=f"{YIFILE_ORIGIN}/f/{key}",
        )
        i = body.find(b"\x89PNG")  # 允许正文前带垃圾（代理双重封装）
        if i >= 0:
            j = body.find(b"IEND", i)
            return body[i:j + 8] if j >= 0 else body[i:]
        await asyncio.sleep(0.5)
    raise ExtractError("captcha", f"验证码图片获取失败（HTTP {status}，重试 3 次）")


async def postDownload(jar: str, info: dict, verycode: str) -> str:
    data = urlencode({"action": "yifile_down", "file_key": info["key"],
                      "csrf": info["csrf"], "verycode": verycode})
    status, body = await _request(
        jar, f"{YIFILE_ORIGIN}/ajax.php",
        referer=f"{YIFILE_ORIGIN}/f/{info['key']}",
        csrfToken=info["csrf"],
        data=data,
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


async def extract(shareUrl: str, cookie: str,
                  captchaFn: Callable[[bytes], str | None] | None) -> ExtractResult:
    """主入口。captchaFn(png字节)->str|None（GUI 对话框/CLI 输入），None 表示放弃。
    无需验证码的分享直接跳过该步。"""
    parsed = parseShareUrl(shareUrl)
    if parsed is None:
        raise ExtractError("other", "不是 YiFile 分享链接")
    key, password = parsed
    jar = _makeJar(cookie)
    try:
        html = await getSharePage(jar, key)
        info = parseSharePage(html)

        base = ""
        if info["hasCaptcha"]:
            for attempt in range(1, MAX_CAPTCHA_ATTEMPTS + 1):
                png = await getCaptcha(jar, key)
                code, confident = recognizeCaptcha(png)
                if code:
                    logger.info("YiFile 验证码 OCR 自动识别: {}{}", code, "" if confident else " (低置信)")
                    # 模拟人工"看图再敲字"的节奏，总时长保持随机 2~5 秒（参考项目实测防限流手段）
                    await asyncio.sleep(random.uniform(2.0, 5.0))
                else:
                    if captchaFn is None:
                        raise ExtractError("aborted", "该分享需要验证码，OCR 未识别出结果且当前环境不支持验证码输入")
                    logger.info("YiFile 验证码 OCR 未出结果，转人工输入")
                    code = captchaFn(png)
                    if code is None:
                        raise ExtractError("aborted", "用户放弃输入验证码")
                text = await postDownload(jar, info, code.strip())
                if text.startswith("true|"):
                    base = text[5:]
                    logger.info("YiFile 验证码通过（第 {} 次）", attempt)
                    break
                logger.warning("YiFile 验证码未通过 ({}/{}), 响应: {!r}", attempt, MAX_CAPTCHA_ATTEMPTS, text[:50])
                if attempt == MAX_CAPTCHA_ATTEMPTS:
                    raise ExtractError("captcha", "验证码未通过——该出口 IP 可能被 YiFile 限流，请稍后重试")
        else:
            # 无验证码表单：页面上已带直链（VIP/credit/免验证分享）
            m = re.search(r'href="([^"]*(?:dl3\.yifile\.com|/down(?:-v2)?\.html)[^"]*)"', html)
            if not m:
                raise ExtractError("other", "页面既无验证码表单也无现成下载链接（结构可能已变化）")
            base = m.group(1)

        dl3 = extractLink(base)
        name = info["name"] or unquote(urlparse(dl3).path.split("/")[-1]) or f"yifile_{key}"
        return ExtractResult(dl3=dl3, name=name, size=info["size"],
                             encrypted=info["encrypted"], password=password)
    finally:
        try:
            os.remove(jar)
        except OSError:
            pass
