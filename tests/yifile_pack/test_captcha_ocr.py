from __future__ import annotations

import cv2
import numpy as np
import pytest

from tests.yifile_pack.test_task import PNG, SAMPLE_PNG, fakeYifile
from yifile_pack import extract as yifile_extract
from yifile_pack.captcha_ocr import recognizeCaptcha
from yifile_pack.extract import ExtractError, extract


@pytest.fixture(autouse=True)
def noOcrPace(monkeypatch):
    """OCR 自动识别后模拟人工节奏的随机 sleep，测试里不等待。"""
    monkeypatch.setattr(yifile_extract.random, "uniform", lambda _a, _b: 0.0)


# ── 识别管线（真实样本基准） ──

def test_recognize_sample_captcha_returns_its_code():
    code, confident = recognizeCaptcha(SAMPLE_PNG.read_bytes())
    assert code == "ZEK5"
    assert confident is True


def test_recognize_blank_image_with_noise_returns_none():
    img = np.full((30, 88, 3), 255, dtype=np.uint8)
    rng = np.random.default_rng(1)
    for _ in range(80):
        y, x = int(rng.integers(0, 30)), int(rng.integers(0, 88))
        img[y, x] = (int(rng.integers(0, 256)), int(rng.integers(0, 256)),
                     int(rng.integers(0, 256)))
    ok, buf = cv2.imencode(".png", img)
    assert ok
    assert recognizeCaptcha(buf.tobytes()) == (None, False)


def test_recognize_invalid_png_returns_none():
    assert recognizeCaptcha(b"not a png") == (None, False)


# ── 提取流程：OCR 优先，人工对话框兜底 ──

async def test_extract_submits_ocr_code_without_dialog(fakeYifile, monkeypatch):
    base = await fakeYifile(withCaptcha=True, validCode="ZEK5",
                            captchaPng=SAMPLE_PNG.read_bytes())
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)

    result = await extract("https://www.yifile.com/f/abc123#pw", cookie="", captchaFn=None)

    assert result.dl3 == f"{base}/file"


async def test_extract_falls_back_to_dialog_when_ocr_has_no_result(fakeYifile, monkeypatch):
    base = await fakeYifile(withCaptcha=True, validCode="1234", captchaPng=PNG)
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)
    seen: list[bytes] = []

    def dialog(png: bytes) -> str:
        seen.append(png)
        return "1234"

    result = await extract("https://www.yifile.com/f/abc123#pw", cookie="", captchaFn=dialog)

    assert result.dl3 == f"{base}/file"
    assert seen == [PNG]


async def test_extract_gives_up_after_three_wrong_ocr_codes(fakeYifile, monkeypatch):
    base = await fakeYifile(withCaptcha=True, validCode="ABCD",
                            captchaPng=SAMPLE_PNG.read_bytes())
    monkeypatch.setattr(yifile_extract, "YIFILE_ORIGIN", base)

    with pytest.raises(ExtractError) as exc:
        await extract("https://www.yifile.com/f/abc123", cookie="", captchaFn=None)

    assert exc.value.reason == "captcha"
