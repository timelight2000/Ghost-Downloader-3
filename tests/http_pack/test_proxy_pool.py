from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from features.http_pack import proxy_pool
from features.http_pack.proxy_pool import (
    BLACKLIST_EXPIRE_SECONDS,
    INITIAL_REPUTATION,
    STRIKE_LIMIT,
    ProxyPool,
    getProxyPool,
    maskProxyUrl,
    normalizeProxyLine,
)


def buildPool(tmp_path: Path, *lines: str) -> ProxyPool:
    path = tmp_path / "proxy.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return ProxyPool(path)


@pytest.mark.parametrize("line, expected", [
    ("http://1.2.3.4:8080", "http://1.2.3.4:8080"),
    ("https://alice:secret@5.6.7.8:1080", "https://alice:secret@5.6.7.8:1080"),
    ("socks5://9.9.9.9:1080", "socks5://9.9.9.9:1080"),
    ("socks5h://u:p@9.9.9.9:1080", "socks5h://u:p@9.9.9.9:1080"),
    ("proxy.example.com:8080", "http://proxy.example.com:8080"),
    ("1.2.3.4:8080", "http://1.2.3.4:8080"),
    ("5.6.7.8:1080:alice:secret", "http://alice:secret@5.6.7.8:1080"),
    ("  http://1.2.3.4:8080  ", "http://1.2.3.4:8080"),
])
def test_normalize_valid(line, expected):
    assert normalizeProxyLine(line) == expected


@pytest.mark.parametrize("line", [
    "",
    "   ",
    "# comment",
    "   # comment",
    "1.2.3.4",
    "1.2.3.4:8080:extra",
    "not a proxy",
    "http://:8080",
])
def test_normalize_invalid(line):
    assert normalizeProxyLine(line) is None


@pytest.mark.parametrize("url, expected", [
    ("http://1.2.3.4:8080", "http://1.2.3.4:8080"),
    ("http://user:pass@1.2.3.4:8080", "http://***@1.2.3.4:8080"),
    ("socks5h://a:b@host.example.com:1080", "socks5h://***@host.example.com:1080"),
])
def test_mask_proxy_url(url, expected):
    assert maskProxyUrl(url) == expected


def test_pool_load_skips_bad_lines(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "# comment", "", "garbage", "2.2.2.2:2")
    assert pool.total_count() == 2
    assert [e.url for e in pool.entries] == ["http://1.1.1.1:1", "http://2.2.2.2:2"]


def test_pool_missing_file_is_empty(tmp_path):
    pool = ProxyPool(tmp_path / "missing.txt")
    assert pool.total_count() == 0
    assert pool.try_acquire() is None


def test_pick_prefers_reputation(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "http://2.2.2.2:1")
    low, high = pool.entries
    low.reputation = 50
    for _ in range(10):
        entry = pool.try_acquire()
        assert entry is high
        pool.release(entry, None)


def test_pick_prefers_proven_within_reputation_tie(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "http://2.2.2.2:1")
    plain, proven = pool.entries
    proven.proven = True
    entry = pool.try_acquire()
    assert entry is proven
    pool.release(entry, None)
    proven.in_use = True
    entry = pool.try_acquire()
    assert entry is plain
    pool.release(entry, None)


def test_pick_random_among_reputation_ties(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "http://2.2.2.2:1")
    picked = set()
    for _ in range(20):
        entry = pool.try_acquire()
        picked.add(entry.url)
        pool.release(entry, None)
    assert len(picked) == 2


def test_pick_excludes_in_use_and_supports_exclude(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "http://2.2.2.2:1")
    a, b = pool.entries
    a.in_use = True
    assert pool.try_acquire() is b  # a 占用 → b
    assert pool.try_acquire() is None  # 全占用
    pool.release(b, None)
    a.in_use = False
    # 两者皆空闲，排除其一得另一个
    assert pool.try_acquire(exclude=a) is b
    pool.release(b, None)
    assert pool.try_acquire(exclude=b) is a
    pool.release(a, None)
    # exclude 是偏好不是禁止：唯一空闲即被排除项时仍返回它（轮换回收语义）
    b.in_use = True
    assert pool.try_acquire(exclude=a) is a
    pool.release(a, None)
    b.in_use = False


def test_pick_next_excludes_tried_and_no_fallback(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "http://2.2.2.2:1")
    a, b = pool.entries
    # 探测顺延：排除已试过的 → 只抽剩余的
    assert pool.try_acquire_next(frozenset({a})) is b
    pool.release(b, None)
    assert pool.try_acquire_next(frozenset({a, b})) is None  # 全被排除 → None，不降级重试
    # 对比：try_acquire 在唯一空闲即被排除项时仍降级返回（轮换回收语义）
    b.in_use = True
    assert pool.try_acquire(exclude=a) is a
    pool.release(a, None)
    b.in_use = False


def test_blacklisted_fallback_when_all_blacklisted(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "http://2.2.2.2:1")
    a, b = pool.entries
    a.blacklisted = True
    entry = pool.try_acquire()
    assert entry is b
    pool.release(entry, None)
    b.blacklisted = True
    entry = pool.try_acquire()
    assert entry in (a, b)  # 全标黑 → 降级使用标黑代理
    pool.release(entry, None)


def test_release_accounting(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1")
    entry = pool.try_acquire()
    pool.release(entry, True)
    assert (entry.reputation, entry.proven, entry.blacklisted, entry.in_use) == \
        (INITIAL_REPUTATION + 1, True, False, False)
    entry.reputation, entry.proven = INITIAL_REPUTATION, False
    pool.release(entry, False)
    assert (entry.reputation, entry.blacklisted, entry.strikes) == (INITIAL_REPUTATION - 1, True, 0)
    assert entry.blacklistedAt is not None  # 标黑记下时刻，供 30 分钟过期判断
    pool.release(entry, None)
    assert entry.reputation == INITIAL_REPUTATION - 1  # 中立释放不动信誉


def test_release_success_does_not_record_blacklist_time(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1")
    entry = pool.try_acquire()
    pool.release(entry, True)
    assert entry.blacklisted is False and entry.blacklistedAt is None
    pool.release(entry, None)
    assert entry.blacklistedAt is None


def test_expire_blacks_only_past_deadline(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "http://2.2.2.2:1", "http://3.3.3.3:1")
    fresh, expired, noMark = pool.entries
    fresh.blacklisted = True
    fresh.blacklistedAt = time.monotonic() - (BLACKLIST_EXPIRE_SECONDS - 1)
    expired.blacklisted = True
    expired.blacklistedAt = time.monotonic() - (BLACKLIST_EXPIRE_SECONDS + 1)

    pool.expireBlacks()

    assert fresh.blacklisted is True  # 未满 30 分钟仍标黑
    assert (expired.blacklisted, expired.blacklistedAt) == (False, None)  # 到期自动恢复
    assert noMark.blacklisted is False


def test_expired_blacklist_is_pickable_again(tmp_path):
    """惰性过期：抽取时解除到期标黑，出口按正常候选参与（高信誉确保选择确定）。"""
    pool = buildPool(tmp_path, "http://1.1.1.1:1", "http://2.2.2.2:1")
    expired, other = pool.entries
    expired.reputation = 101
    expired.blacklisted = True
    expired.blacklistedAt = time.monotonic() - (BLACKLIST_EXPIRE_SECONDS + 1)
    assert pool.try_acquire() is expired  # 未到期时同场景会抽中 other
    pool.release(expired, None)


def test_strikes(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1")
    entry = pool.entries[0]
    assert pool.noteStrike(entry) == 1
    assert pool.noteStrike(entry) == STRIKE_LIMIT
    pool.clearStrikes(entry)
    assert entry.strikes == 0


def test_reset_for_new_task(tmp_path):
    pool = buildPool(tmp_path, "http://1.1.1.1:1")
    entry = pool.entries[0]
    entry.blacklisted, entry.blacklistedAt, entry.proven, entry.strikes, entry.reputation = \
        True, time.monotonic(), True, 1, 77
    pool.reset_for_new_task()
    assert (entry.blacklisted, entry.blacklistedAt, entry.proven, entry.strikes, entry.reputation) == \
        (False, None, False, 0, 77)


def test_reload_adds_removes_and_keeps_state(tmp_path):
    path = tmp_path / "proxy.txt"
    path.write_text("http://1.1.1.1:1\nhttp://2.2.2.2:1\n", encoding="utf-8")
    pool = ProxyPool(path)
    kept = pool.entries[0]
    kept.reputation = 42
    kept.in_use = True
    pool._mtime = -1.0  # 强制视为 mtime 变化
    path.write_text("http://1.1.1.1:1\nhttp://3.3.3.3:1\n", encoding="utf-8")
    pool.reload_if_changed()
    assert {e.url for e in pool.entries} == {"http://1.1.1.1:1", "http://3.3.3.3:1"}
    assert kept in pool.entries
    assert (kept.reputation, kept.in_use, kept.removed) == (42, True, False)


def test_reload_on_real_mtime_change(tmp_path):
    path = tmp_path / "proxy.txt"
    path.write_text("http://1.1.1.1:1\n", encoding="utf-8")
    pool = ProxyPool(path)
    st = path.stat()
    path.write_text("http://1.1.1.1:1\nhttp://2.2.2.2:1\n", encoding="utf-8")
    os.utime(path, (st.st_atime, st.st_mtime + 10))
    pool.reload_if_changed()
    assert pool.total_count() == 2


def test_reload_keeps_removed_in_use_until_released(tmp_path):
    path = tmp_path / "proxy.txt"
    path.write_text("http://1.1.1.1:1\n", encoding="utf-8")
    pool = ProxyPool(path)
    entry = pool.entries[0]
    entry.in_use = True
    pool._mtime = -1.0
    path.write_text("", encoding="utf-8")
    pool.reload_if_changed()
    assert pool.total_count() == 0
    assert pool.try_acquire() is None
    assert entry.removed and entry in pool.entries
    pool.release(entry, None)
    assert entry not in pool.entries


def test_get_proxy_pool_lifecycle(config, tmp_path):
    proxy_pool._proxyPool = None
    path = tmp_path / "proxy.txt"
    path.write_text("http://1.1.1.1:1\n", encoding="utf-8")
    from app.config.cfg import cfg
    cfg.proxyPoolPath.value = str(path)
    cfg.proxyPoolEnabled.value = True
    pool = getProxyPool()
    assert pool is not None and pool.total_count() == 1
    assert getProxyPool() is pool
    cfg.proxyPoolPath.value = str(tmp_path / "other.txt")
    assert getProxyPool() is not pool
    cfg.proxyPoolEnabled.value = False
    assert getProxyPool() is None
    assert proxy_pool._proxyPool is None
    proxy_pool._proxyPool = None
