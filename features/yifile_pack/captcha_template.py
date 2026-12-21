from __future__ import annotations

import threading
from pathlib import Path

import cv2
import numpy as np

from loguru import logger

from .captcha_ocr import _denoise, _top4Keep

# 模板库：自监督构建（见 features/yifile_pack/data/README.md）。
# 从 241 张真实验证码按颜色分割出 964 个单字符，形状聚类为 36 簇（32 个字符，
# 数字 2-9 + 24 个字母，无 I/O/0/1），人工逐簇确认身份后取多样旋转模板 396 份。
# 推理：每字符旋转搜索(-15..15 度) x 模板库归一化互相关，逐字取最优。
# 留集(30 张未见图)人工核对 30/30 全对；通用 OCR 模型同条件仅 ~9% 整码正确率。

_TPL_PATH = Path(__file__).parent / "data" / "captcha_templates.npz"
CANON = 32
ANGLES = np.arange(-15, 15.5, 1.5)

_tplFlat: np.ndarray | None = None
_tplGroups: list[tuple[str, int, int]] | None = None
_tplLock = threading.Lock()


def _cropToCanon(sub: np.ndarray, angle: float = 0.0) -> np.ndarray:
    """彩色紧凑裁剪 -> 软二值化 32x32（字符=高值），保持宽高比居中。"""
    gray = cv2.cvtColor(sub, cv2.COLOR_BGR2GRAY)
    big = cv2.resize(gray, None, fx=4, fy=4, interpolation=cv2.INTER_CUBIC)
    if angle:
        h, w = big.shape
        m = cv2.getRotationMatrix2D((w / 2, h / 2), angle, 1.0)
        cos, sin = abs(m[0, 0]), abs(m[0, 1])
        nw, nh = int(h * sin + w * cos) + 8, int(h * cos + w * sin) + 8
        m[0, 2] += nw / 2 - w / 2
        m[1, 2] += nh / 2 - h / 2
        big = cv2.warpAffine(big, m, (nw, nh), flags=cv2.INTER_CUBIC, borderValue=255)
    _, th = cv2.threshold(big, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    ys, xs = np.where(th > 0)
    if len(ys) == 0:
        return np.zeros((CANON, CANON), dtype=np.float32)
    tight = big[ys.min():ys.max() + 1, xs.min():xs.max() + 1]
    inv = 255 - tight
    h, w = inv.shape
    scale = (CANON - 4) / max(h, w)
    nh, nw = max(1, int(h * scale)), max(1, int(w * scale))
    small = cv2.resize(inv, (nw, nh), interpolation=cv2.INTER_AREA)
    canvas = np.zeros((CANON, CANON), dtype=np.float32)
    y0 = (CANON - nh) // 2
    x0 = (CANON - nw) // 2
    canvas[y0:y0 + nh, x0:x0 + nw] = small.astype(np.float32) / 255.0
    return canvas


def _splitColors(clean: np.ndarray) -> list[np.ndarray]:
    """按颜色分割出 4 个字符紧凑裁剪（yifile 每字一色），按 x 排序。"""
    flat = clean.reshape(-1, 3).astype(np.int32)
    key = (flat[:, 0] << 16) | (flat[:, 1] << 8) | flat[:, 2]
    vals, counts = np.unique(key, return_counts=True)
    bgKey = int(vals[np.argmax(counts)])
    cand = [(int(c), int(v)) for v, c in zip(vals.tolist(), counts.tolist()) if int(v) != bgKey]
    if len(cand) < 4:
        return []
    top4 = [v for c, v in sorted(cand, reverse=True)[:4]]
    out: list[tuple[int, np.ndarray]] = []
    for v in top4:
        carr = np.array([(v >> 16) & 255, (v >> 8) & 255, v & 255], dtype=np.uint8)
        mask = (clean == carr).all(axis=2)
        if mask.sum() < 8:
            return []
        ys, xs = np.where(mask)
        sub = clean[ys.min():ys.max() + 1, xs.min():xs.max() + 1].copy()
        out.append((int(xs.min()), sub))
    out.sort(key=lambda t: t[0])
    return [sub for _, sub in out]


def _loadTemplates() -> tuple[np.ndarray, list[tuple[str, int, int]]]:
    """载入模板库并建 字符->模板区间 索引（同字符模板连续排列）。"""
    global _tplFlat, _tplGroups
    if _tplFlat is None:
        with _tplLock:
            if _tplFlat is None:
                d = np.load(_TPL_PATH)
                tpls = d["tpls"]
                chars = [str(x) for x in d["chars"]]
                flat = tpls.reshape(tpls.shape[0], -1).astype(np.float32)
                flat -= flat.mean(axis=1, keepdims=True)
                nrm = np.linalg.norm(flat, axis=1, keepdims=True)
                nrm[nrm == 0] = 1
                _tplFlat = flat / nrm
                groups: list[tuple[str, int, int]] = []
                i = 0
                while i < len(chars):
                    j = i
                    while j < len(chars) and chars[j] == chars[i]:
                        j += 1
                    groups.append((chars[i], i, j))
                    i = j
                _tplGroups = groups
    return _tplFlat, _tplGroups


def _classifyCrop(sub: np.ndarray) -> tuple[str | None, float, float]:
    """单字符：旋转搜索 x 模板库。
    返回 (字符, 最优字符分, 次优字符分)——margin 按"字符"计（跨角度取每字符最高分后
    取前二），可作置信度：margin 小 = 两个字符难分。"""
    flat, groups = _loadTemplates()
    best: dict[str, float] = {}
    for a in ANGLES:
        c = _cropToCanon(sub, float(a))
        cn = c - c.mean()
        n = np.sqrt((cn * cn).sum())
        if n < 1e-6:
            continue
        cn = cn.ravel() / n
        scores = flat @ cn
        for ch, s0, s1 in groups:
            s = float(scores[s0:s1].max())
            if s > best.get(ch, -2.0):
                best[ch] = s
    if not best:
        return None, -2.0, -2.0
    top2 = sorted(best.items(), key=lambda kv: -kv[1])
    second = top2[1][1] if len(top2) > 1 else -2.0
    return top2[0][0], top2[0][1], second


def recognizeByTemplate(png: bytes) -> tuple[str | None, float]:
    """模板库识别 yifile 验证码（纯本地，~100ms/张）。

    返回 (4 位大写字母数字, 最小字符 margin)；分割失败/无匹配返回 (None, 0.0)。
    margin < 0.02 表示有字符两可，调用方可结合 RapidOCR 兜底结果决策。
    """
    try:
        img = cv2.imdecode(np.frombuffer(png, dtype=np.uint8), cv2.IMREAD_COLOR)
        if img is None or min(img.shape[:2]) < 8:
            return None, 0.0
        dn, bgarr = _denoise(img)
        clean = _top4Keep(dn, bgarr)
        subs = _splitColors(clean)
        if len(subs) != 4:
            return None, 0.0
        code: list[str] = []
        minMargin = 1.0
        for sub in subs:
            ch, s1, s2 = _classifyCrop(sub)
            if ch is None:
                return None, 0.0
            code.append(ch)
            minMargin = min(minMargin, s1 - s2)
        return "".join(code), float(minMargin)
    except Exception as e:
        logger.warning("YiFile 验证码模板识别失败: {!r}", e)
        return None, 0.0
