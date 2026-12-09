# -*- coding: utf-8 -*-
"""向量夹具缓存优先命中：_cache_hit 三分支纯本地断言，全程不联网。

命中（哈希一致）→ 跳过网络；未命中（哈希不符 / 文件缺失）→ 走网络重拉，
重拉哈希不符仍 RuntimeError，fail-closed 语义不变。
"""
import hashlib

from conftest import _cache_hit


def test_cache_hit_when_hash_matches(tmp_path):
    p = tmp_path / "vec.json"
    p.write_bytes(b"golden")
    assert _cache_hit(str(p), hashlib.sha256(b"golden").hexdigest()) is True


def test_cache_miss_when_hash_mismatch(tmp_path):
    p = tmp_path / "vec.json"
    p.write_bytes(b"golden")
    assert _cache_hit(str(p), "0" * 64) is False


def test_cache_miss_when_file_absent(tmp_path):
    assert _cache_hit(str(tmp_path / "absent.json"), "0" * 64) is False
