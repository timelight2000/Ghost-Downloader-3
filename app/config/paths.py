from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from PySide6.QtCore import QStandardPaths

EXECUTABLE_PATH = (
    Path(os.environ["APPIMAGE"]) if "APPIMAGE" in os.environ
    else Path(sys.argv[0]).resolve() if "__compiled__" in globals()
    else Path(sys.executable).resolve()
)

# 非编译模式下数据目录跟随启动目录（portable 语义），但必须解析为绝对路径：
# 子进程（扇出 xray）以自身目录为 cwd 启动，相对路径会导致其找不到配置文件
EXECUTABLE_DIR = (
    Path(sys.executable).resolve().parent
    if "__compiled__" in globals()
    else Path(".").resolve()
)

APP_DIR = EXECUTABLE_DIR.parent.parent if sys.platform == "darwin" else EXECUTABLE_DIR

APP_DATA_DIR = (
    EXECUTABLE_DIR / "GhostDownloader"
    if (EXECUTABLE_DIR / "GhostDownloader").is_dir()
    else Path(QStandardPaths.writableLocation(
        QStandardPaths.StandardLocation.GenericDataLocation
    )) / "GhostDownloader"
)

PORTABLE_DIR = EXECUTABLE_DIR / "GhostDownloader"

SEED_FEATURES_DIR = EXECUTABLE_DIR / "features"
FEATURES_DIR = (
    SEED_FEATURES_DIR
    if "__compiled__" not in globals()
    else APP_DATA_DIR / "features"
)
USER_DATA_DIR = Path(QStandardPaths.writableLocation(
    QStandardPaths.StandardLocation.GenericDataLocation
)) / "GhostDownloader"

DOWNLOAD_DIR = Path(QStandardPaths.writableLocation(
    QStandardPaths.StandardLocation.DownloadLocation
))


def isPortable() -> bool:
    return APP_DATA_DIR == PORTABLE_DIR


def migrate(target: Path) -> None:
    from loguru import logger
    logger.remove()
    source = APP_DATA_DIR
    target.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, target, dirs_exist_ok=True)
    _rewriteDataDirPaths(target, source, target)
    if isPortable():
        source.rename(source.with_suffix(".bak"))


def _rewriteDataDirPaths(dataDir: Path, oldRoot: Path, newRoot: Path) -> None:
    """数据目录迁移后，把 UserConfig.json 里仍指向旧数据目录的路径（如 ProxyPoolPath）
    改写到新位置，否则配置值悬空指向旧目录导致池文件等路径失效。"""
    import json

    configFile = dataDir / "UserConfig.json"
    if not configFile.is_file():
        return
    try:
        data = json.loads(configFile.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    remapped = _replacePaths(data, str(oldRoot), str(newRoot))
    if remapped != data:
        configFile.write_text(json.dumps(remapped, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")


def _replacePaths(value, oldRoot: str, newRoot: str):
    """配置 JSON 中所有字符串值（含列表项）里的旧数据目录前缀替换为新目录。"""
    if isinstance(value, str):
        return value.replace(oldRoot, newRoot)
    if isinstance(value, list):
        return [_replacePaths(item, oldRoot, newRoot) for item in value]
    if isinstance(value, dict):
        return {key: _replacePaths(item, oldRoot, newRoot) for key, item in value.items()}
    return value
