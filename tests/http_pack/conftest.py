from __future__ import annotations

import pytest

from app.config.cfg import cfg


@pytest.fixture(autouse=True)
def isolatePoolConfig():
    """每个用例独立于前一个用例的池配置。

    池测试直接写 cfg（proxyPoolEnabled / proxyPoolPath / autoSpeedUp），
    若不恢复会泄漏进后续不请求 config 的用例，使它们误入池模式
    （代理服务器已随前一个用例销毁，分片会在死代理上无限轮换）。
    """
    saved = (cfg.proxyPoolEnabled.value, cfg.proxyPoolPath.value, cfg.autoSpeedUp.value)
    yield
    cfg.proxyPoolEnabled.value, cfg.proxyPoolPath.value, cfg.autoSpeedUp.value = saved
