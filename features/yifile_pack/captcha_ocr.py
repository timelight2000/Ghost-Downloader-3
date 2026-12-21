from __future__ import annotations

import threading

from loguru import logger

# OCR 依赖（rapidocr-onnxruntime / opencv-python / numpy，见 pyproject.toml）
# 缺失时优雅降级：recognizeCaptcha 返回 (None, False)，extract 换图重试后报识别失败
try:
    import cv2
    import numpy as np
except ImportError:  # pragma: no cover
    cv2 = None
    np = None

# yifile 验证码 4 列 x 位置（相对图宽，实测稳定）
OC_COL = (0.15, 0.34, 0.56, 0.75)

_engine = None
_engineLock = threading.Lock()


def _getEngine():
    """RapidOCR 引擎单例（懒加载，首次约 1s；onnxruntime 会话可跨线程并发调用）。"""
    global _engine
    if _engine is None:
        with _engineLock:
            if _engine is None:
                from rapidocr_onnxruntime import RapidOCR
                _engine = RapidOCR()
    return _engine


def _denoise(img):
    """yifile 验证码去噪（移植自参考项目）：
    众数颜色=底色；非底色像素若 8 邻域（越界按底色）全为底色则是孤立噪点，
    视同底色。返回 (去噪彩色图, 底色数组)。"""
    flat = img.reshape(-1, 3).astype(np.int32)
    key = (flat[:, 0] << 16) | (flat[:, 1] << 8) | flat[:, 2]
    vals, counts = np.unique(key, return_counts=True)
    bg = int(vals[np.argmax(counts)])
    bgarr = np.array([(bg >> 16) & 255, (bg >> 8) & 255, bg & 255], dtype=np.uint8)
    is_bg = (img == bgarr).all(axis=2)
    p = np.pad(is_bg, 1, mode="constant", constant_values=True)
    h, w = is_bg.shape
    ands = np.ones((h, w), dtype=bool)
    for dy in (-1, 0, 1):
        for dx in (-1, 0, 1):
            if dy == 0 and dx == 0:
                continue
            ands &= p[1 + dy:1 + dy + h, 1 + dx:1 + dx + w]
    out = img.copy()
    out[(~is_bg) & ands] = bgarr
    return out, bgarr


def _top4Keep(dn, bgarr, nKeep=4):
    """只保留出现次数最多的 nKeep 种非底色颜色（yifile 验证码每字颜色唯一，
    抗锯齿光晕/残噪颜色只出现 1~2 次），其余像素全部还原为底色。
    结果：白底 + 4 个原色字符，零噪点。"""
    bgKey = (int(bgarr[0]) << 16) | (int(bgarr[1]) << 8) | int(bgarr[2])
    flat = dn.reshape(-1, 3).astype(np.int32)
    key = (flat[:, 0] << 16) | (flat[:, 1] << 8) | flat[:, 2]
    vals, counts = np.unique(key, return_counts=True)
    cand = [(int(c), int(v)) for v, c in zip(vals.tolist(), counts.tolist()) if int(v) != bgKey]
    top = [v for c, v in sorted(cand, reverse=True)[:nKeep]]
    out = dn.copy()
    for v, c in zip(vals.tolist(), counts.tolist()):
        v0 = int(v)
        if v0 == bgKey or v0 in top:
            continue
        carr = np.array([(v0 >> 16) & 255, (v0 >> 8) & 255, v0 & 255], dtype=np.uint8)
        out[(dn == carr).all(axis=2)] = bgarr
    return out


def _slots(variant, items) -> dict[int, str]:
    """某变体的 OCR 结果 -> {slot: 字符}（按 4 固定列吸附）。
    item 内字符均匀分布估计 x，再吸附到最近的列中心。"""
    w = variant.shape[1] or 1
    s: dict[int, str] = {}
    for box, text, _score in items:
        text = str(text or "")
        if not text or len(box) < 4:
            continue
        x0 = min(pt[0] for pt in box)
        x1 = max(pt[0] for pt in box)
        for k, ch in enumerate(text.upper()):
            if not (ch.isascii() and ch.isalnum()):
                continue
            xc = x0 + (k + 0.5) * (x1 - x0) / len(text)
            rel = xc / w
            slot = min(range(4), key=lambda i: abs(rel - OC_COL[i]))
            s.setdefault(slot, ch)
    return s


def recognizeCaptcha(png: bytes) -> tuple[str | None, bool]:
    """识别 yifile 验证码（纯本地推理，零联网）。

    首选模板库（同源自监督模板 + 旋转搜索，留集 30/30；通用模型同条件仅 ~9%
    整码正确率）；模板库缺失/分割失败时回退 RapidOCR 管线。

    管线（RapidOCR 兜底，与参考项目实测一致）：去噪（众数底色 + 8 邻域孤立点）→
    只保留 4 种最频繁非底色颜色（每字一色，光晕是低频色）→
    1x 原尺寸识别（最准；放大引入 J→1、Z→2、V→A 混淆）→
    1x 漏字时用 6x/10x 补位。

    返回 (4 位大写字母数字, 模板库高置信 or RapidOCR 独立给出完整 4 位)；
    无可用结果、依赖缺失或推理异常时返回 (None, False)，调用方换图重试后报识别失败。
    """
    # 1) 模板库（懒加载，避免与 captcha_template 循环导入）
    try:
        from .captcha_template import recognizeByTemplate
        code, margin = recognizeByTemplate(png)
        if code:
            return code, margin >= 0.02
    except Exception:
        pass  # 模板库不可用（文件缺失/版本不匹配），走兜底
    if cv2 is None or np is None:
        return None, False
    try:
        img = cv2.imdecode(np.frombuffer(png, dtype=np.uint8), cv2.IMREAD_COLOR)
        if img is None or min(img.shape[:2]) < 8:
            return None, False
        dn, bgarr = _denoise(img)
        clean = _top4Keep(dn, bgarr)
        engine = _getEngine()
        pos: list[str | None] = [None, None, None, None]
        confident = False
        for fx in (1, 6, 10):
            variant = clean if fx == 1 else cv2.resize(
                clean, None, fx=fx, fy=fx, interpolation=cv2.INTER_CUBIC)
            result, _elapse = engine(variant)
            slots = _slots(variant, result or [])
            if fx == 1:
                pos = [slots.get(i) for i in range(4)]
                confident = all(p is not None for p in pos)
                if confident:
                    break
            else:
                for i in range(4):
                    if pos[i] is None and slots.get(i):
                        pos[i] = slots[i]
        if any(p is None for p in pos):
            return None, False
        return "".join(pos), confident
    except Exception as e:
        logger.warning("YiFile 验证码 OCR 识别失败: {!r}", e)
        return None, False
