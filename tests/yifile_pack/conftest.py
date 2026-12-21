from __future__ import annotations

import pytest

from yifile_pack.extract import ExtractError


@pytest.fixture(autouse=True)
def browserUnavailableByDefault(monkeypatch):
    """回环假服务器无法驱动真实浏览器/CF 流程：默认让浏览器路径抛 'browser'，
    验证码分享回退 curl 流程（既有 curl 用例按此语义运行）。
    需要验证浏览器路径决策的用例自行覆盖 extractWithBrowser 替身。"""
    async def _noBrowser(*_args, **_kwargs):
        raise ExtractError("browser", "browser path unavailable (test)")
    monkeypatch.setattr("yifile_pack.browser_extract.extractWithBrowser", _noBrowser)
