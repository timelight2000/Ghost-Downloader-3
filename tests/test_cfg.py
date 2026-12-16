from __future__ import annotations

import json
from pathlib import Path

from app.config.cfg import BUILTIN_YIFILE_PRESET, YIFILE_UA, cfg, ensureBuiltinIdentityPresets

OLD_PRESETS = [{
    "name": "百度网盘客户端",
    "clientProfile": "raw",
    "userAgent": "pan.baidu.com",
    "hosts": ["*.pcs.baidu.com"],
    "isEnabled": True,
}]


def loadFrom(tmp_path: Path, data: dict | None) -> Path:
    configFile = tmp_path / "UserConfig.json"
    if data is not None:
        configFile.write_text(json.dumps(data), encoding="utf-8")
    cfg.load(configFile)
    return configFile


def resetPresets() -> None:
    cfg.set(cfg.identityPresets, cfg.identityPresets.defaultValue, save=False)
    cfg.set(cfg.identityPresetsMerged, cfg.identityPresetsMerged.defaultValue, save=False)


def test_migration_adds_yifile_preset_to_old_config(tmp_path):
    configFile = loadFrom(tmp_path, {"Network": {"IdentityPresets": json.dumps(OLD_PRESETS)}})
    try:
        ensureBuiltinIdentityPresets()

        presets = cfg.identityPresets.value
        assert len(presets) == 2
        assert presets[0] == OLD_PRESETS[0]
        assert presets[1] == BUILTIN_YIFILE_PRESET
        assert cfg.identityPresetsMerged.value is True

        persisted = json.loads(configFile.read_text(encoding="utf-8"))
        saved = json.loads(persisted["Network"]["IdentityPresets"])
        assert saved == [OLD_PRESETS[0], BUILTIN_YIFILE_PRESET]
        assert persisted["Network"]["IdentityPresetsMerged"] is True
    finally:
        resetPresets()


def test_migration_does_not_readd_user_removed_preset(tmp_path):
    configFile = loadFrom(tmp_path, {"Network": {"IdentityPresets": json.dumps(OLD_PRESETS)}})
    try:
        ensureBuiltinIdentityPresets()
        # 用户手动删除 YiFile 预设并落盘
        cfg.set(cfg.identityPresets,
                [p for p in cfg.identityPresets.value if "*.yifile.com" not in p["hosts"]])

        cfg.load(configFile)
        ensureBuiltinIdentityPresets()

        assert all("*.yifile.com" not in p["hosts"] for p in cfg.identityPresets.value)
    finally:
        resetPresets()


def test_migration_fresh_config_gets_builtin_preset(tmp_path):
    loadFrom(tmp_path, None)  # 配置文件不存在
    try:
        ensureBuiltinIdentityPresets()

        assert any(p == BUILTIN_YIFILE_PRESET for p in cfg.identityPresets.value)
        assert cfg.identityPresetsMerged.value is True
        persisted = json.loads((tmp_path / "UserConfig.json").read_text(encoding="utf-8"))
        assert persisted["Network"]["IdentityPresetsMerged"] is True
    finally:
        resetPresets()


def test_default_identity_preset_matches_yifile_hosts():
    cfg.set(cfg.identityPresets, cfg.identityPresets.defaultValue, save=False)
    try:
        from app.client import matchIdentityPreset

        for host in ("yifile.com", "www.yifile.com", "dl3.yifile.com"):
            preset = matchIdentityPreset(host)
            assert preset is not None
            assert preset["userAgent"] == YIFILE_UA
            assert preset["clientProfile"] == "raw"
        assert matchIdentityPreset("notyifile.com") is None
    finally:
        cfg.set(cfg.identityPresets, cfg.identityPresets.defaultValue, save=False)
