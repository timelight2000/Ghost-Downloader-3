from __future__ import annotations

import json

from app.config import paths
from app.config.serializers import PathSerializer


def relocate(value, oldFolder, newFolder):
    return PathSerializer(newFolder).deserialize(PathSerializer(oldFolder).serialize(value))


def test_move_keeps_path_inside(tmp_path):
    oldFolder = tmp_path / "old" / "GhostDownloader"
    newFolder = tmp_path / "new" / "GhostDownloader"

    assert relocate(f"{oldFolder}/FFmpeg", oldFolder, newFolder) == (newFolder / "FFmpeg").as_posix()
    assert relocate(str(oldFolder), oldFolder, newFolder) == newFolder.as_posix()


def test_move_keeps_path_outside_unchanged(tmp_path):
    oldFolder = tmp_path / "old" / "GhostDownloader"
    outside = (tmp_path / "Movies").as_posix()

    assert relocate(outside, oldFolder, tmp_path / "new" / "GhostDownloader") == outside
    assert relocate("", oldFolder, tmp_path / "new" / "GhostDownloader") == ""


def test_move_keeps_each_recent_folder(tmp_path):
    oldFolder = tmp_path / "old" / "GhostDownloader"
    newFolder = tmp_path / "new" / "GhostDownloader"
    outside = (tmp_path / "Movies").as_posix()

    assert relocate([f"{oldFolder}/Saved", outside], oldFolder, newFolder) == [
        (newFolder / "Saved").as_posix(), outside,
    ]


def test_load_repairs_stale_path_when_moved_copy_exists(tmp_path):
    newFolder = tmp_path / "new" / "GhostDownloader"
    (newFolder / "FFmpeg").mkdir(parents=True)
    stale = (tmp_path / "old" / "GhostDownloader" / "FFmpeg").as_posix()

    assert PathSerializer(newFolder).deserialize(stale) == (newFolder / "FFmpeg").as_posix()


def test_load_keeps_stale_path_without_moved_copy(tmp_path):
    newFolder = tmp_path / "new" / "GhostDownloader"
    newFolder.mkdir(parents=True)
    stale = (tmp_path / "old" / "GhostDownloader" / "FFmpeg").as_posix()

    assert PathSerializer(newFolder).deserialize(stale) == stale


def test_rewrite_data_dir_paths_updates_user_config(tmp_path):
    """数据目录迁移后，UserConfig.json 中指向旧数据目录的路径改写到新位置，
    指向数据目录之外的路径（下载目录等）不动。"""
    oldRoot = tmp_path / "old" / "GhostDownloader"
    newRoot = tmp_path / "new" / "GhostDownloader"
    oldRoot.mkdir(parents=True)
    newRoot.mkdir(parents=True)
    config = {
        "GeneralDownload": {
            "ProxyPoolPath": str(oldRoot) + "\\proxy.txt",
            "DownloadFolder": "C:\\Users\\time\\Downloads",
            "RecentFolders": [str(oldRoot) + "\\Saved", "D:\\Movies"],
        }
    }
    (newRoot / "UserConfig.json").write_text(json.dumps(config, indent=2), encoding="utf-8")

    paths._rewriteDataDirPaths(newRoot, oldRoot, newRoot)

    data = json.loads((newRoot / "UserConfig.json").read_text(encoding="utf-8"))
    assert data["GeneralDownload"]["ProxyPoolPath"] == str(newRoot) + "\\proxy.txt"
    assert data["GeneralDownload"]["DownloadFolder"] == "C:\\Users\\time\\Downloads"
    assert data["GeneralDownload"]["RecentFolders"] == [str(newRoot) + "\\Saved", "D:\\Movies"]


def test_rewrite_data_dir_paths_tolerates_missing_and_broken(tmp_path):
    newRoot = tmp_path / "new" / "GhostDownloader"
    newRoot.mkdir(parents=True)
    # 无 UserConfig.json：不抛异常
    paths._rewriteDataDirPaths(newRoot, tmp_path / "old", newRoot)
    # 损坏的 JSON：不抛异常，文件原样保留
    broken = newRoot / "UserConfig.json"
    broken.write_text("{broken", encoding="utf-8")
    paths._rewriteDataDirPaths(newRoot, tmp_path / "old", newRoot)
    assert broken.read_text(encoding="utf-8") == "{broken"
