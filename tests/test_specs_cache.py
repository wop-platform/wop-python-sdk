# -*- coding: utf-8 -*-
"""向量夹具缓存优先命中：_cache_hit 三分支纯本地断言，断言本身不联网
（夹具获取沿用 conftest 模块级机制，冷缓存仍需一次网络）。

命中（哈希一致）→ 跳过网络；未命中（哈希不符 / 文件缺失 / 读取失败）→ 走网络重拉，
重拉哈希不符仍 RuntimeError，fail-closed 语义不变。
"""
import builtins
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


def test_cache_miss_when_read_fails(tmp_path, monkeypatch):
    p = tmp_path / "vec.json"
    p.write_bytes(b"golden")

    def _boom(*args, **kwargs):
        raise OSError("read failed")

    monkeypatch.setattr(builtins, "open", _boom)
    assert _cache_hit(str(p), "0" * 64) is False
