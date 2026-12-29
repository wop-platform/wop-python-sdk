# -*- coding: utf-8 -*-
"""事项 185 试点：Hypothesis 属性测试与 RuleBasedStateMachine 模型测试。

- 属性：b64url 严格往返、body_json 与 stdlib 等价与拒绝文案、签名往返与 SM2 k 边界；
- 模型：配置加载缓存跨路径/跨发现来源的缓存键与清理语义。
属性与状态机均固定 derandomize 保证 mutmut 前后用例序列可复现。
"""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import Phase, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, rule, run_state_machine_as_test

from wop_sdk.body_json import dumps
from wop_sdk.config import clear_cache, load, load_default
from wop_sdk.config._loader import CONFIG_FILE_ENV, CONFIG_FILE_OVERRIDE_ENV
from wop_sdk.encoding import b64url_decode, b64url_encode
from wop_sdk.errors import ConfigurationError, SignatureVerifyError
from wop_sdk.keys import (
    load_rsa_private_key,
    load_rsa_public_key,
    load_sm2_private_key,
    load_sm2_public_key,
)
from wop_sdk.signature import sign, verify
from wop_sdk.sm2crypto import Sm2Ops
from wop_sdk.suites import parse_suite

RSA_SUITE = parse_suite("WOP-RSA3072-SHA256")
SM2_SUITE = parse_suite("WOP-SM2-SM3")
# GB/T 32918.5 sm2p256v1 曲线阶（独立硬编码，禁止从被测模块导入）
SM2_N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123


def _raises_message(exc_type, message, fn):
    with pytest.raises(exc_type) as exc:
        fn()
    assert str(exc.value) == message


@given(data=st.binary(min_size=1, max_size=48))
@settings(deadline=None, max_examples=40, derandomize=True)
def test_b64url_roundtrip_is_strict_and_unpadded(data):
    encoded = b64url_encode(data)
    assert "=" not in encoded
    assert b64url_decode(encoded) == data
    # 逐长度覆盖 % 4 == 1/2/3 的补位路径，避免随机长度遗漏
    for size in range(1, 13):
        sample = (data * (size // len(data) + 1))[:size]
        assert b64url_decode(b64url_encode(sample)) == sample
    _raises_message(ValueError, "base64url 输入为空", lambda: b64url_decode(""))
    _raises_message(
        ValueError,
        "base64url 严格模式：拒绝 '=' 填充",
        lambda: b64url_decode(encoded + "="),
    )
    _raises_message(ValueError, "base64url 字母表外字符", lambda: b64url_decode("AB!D"))
    _raises_message(
        ValueError, "base64url 长度非法（% 4 == 1）", lambda: b64url_decode("AAAAA")
    )
    _raises_message(
        ValueError,
        "base64url 尾随位非 canonical（len % 4 == 2，尾字符低 4 位须为零）",
        lambda: b64url_decode("AB"),
    )
    _raises_message(
        ValueError,
        "base64url 尾随位非 canonical（len % 4 == 3，尾字符低 2 位须为零）",
        lambda: b64url_decode("AAB"),
    )


_JSON_LEAVES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(10 ** 15), max_value=10 ** 15),
    st.floats(allow_nan=False, allow_infinity=False, width=64),
    st.text(max_size=20),
)
_JSON_VALUES = st.recursive(
    _JSON_LEAVES,
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(st.text(max_size=5), children, max_size=3),
    ),
    max_leaves=8,
)
_BAD_KEYS = st.one_of(st.tuples(st.integers()), st.binary(min_size=1, max_size=4))


@given(value=_JSON_VALUES, bad_key=_BAD_KEYS)
@settings(deadline=None, max_examples=40, derandomize=True)
def test_body_json_matches_stdlib_and_rejects_invalid(value, bad_key):
    text = dumps(value)
    assert text == json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    assert json.loads(text) == value

    with pytest.raises(TypeError) as exc:
        dumps({bad_key: 1})
    assert str(exc.value) == (
        "keys must be str, int, float, bool or None, not %s" % type(bad_key).__name__
    )

    loop = []
    loop.append(loop)
    _raises_message(ValueError, "Circular reference detected", lambda: dumps(loop))

    overflow = datetime.max.replace(tzinfo=timezone(timedelta(hours=-12)))
    _raises_message(
        ValueError,
        "datetime 换算到 +08:00 后超出可表示范围",
        lambda: dumps(overflow),
    )


@pytest.fixture(scope="module")
def signature_fixtures(vec_keys, vectors):
    rsa_priv = load_rsa_private_key(vec_keys["rsa3072"]["privatePkcs8B64"], 3072)
    rsa_pub = load_rsa_public_key(vec_keys["rsa3072"]["publicSpkiB64"], 3072)
    sm2_pub = load_sm2_public_key(vec_keys["sm2"]["publicPointB64"])
    sm2_priv = load_sm2_private_key(vec_keys["sm2"]["privateDB64"])
    user_id = vectors["inputs"]["sm2UserId"]
    sm2_ops = Sm2Ops(sm2_priv.hex(), sm2_pub.xy_hex, user_id=user_id)
    return rsa_priv, rsa_pub, sm2_ops


@given(msg=st.binary(min_size=0, max_size=32))
@settings(deadline=None, max_examples=15, derandomize=True)
def test_sign_verify_roundtrip_and_sm2_k_bounds(signature_fixtures, msg):
    rsa_priv, rsa_pub, sm2_ops = signature_fixtures
    rsa_sig = sign(RSA_SUITE, rsa_priv, msg)
    verify(RSA_SUITE, rsa_pub, msg, rsa_sig)
    with pytest.raises(SignatureVerifyError):
        verify(RSA_SUITE, rsa_pub, msg + b"tampered", rsa_sig)

    for k in (1, 2, SM2_N - 1):
        k_bytes = k.to_bytes(32, "big")
        sm2_sig = sign(SM2_SUITE, sm2_ops, msg, csprng=lambda _n, kb=k_bytes: kb)
        verify(SM2_SUITE, sm2_ops, msg, sm2_sig)
        with pytest.raises(SignatureVerifyError):
            verify(SM2_SUITE, sm2_ops, msg + b"tampered", sm2_sig)


def _config_payload(vec_keys, app_key):
    return {
        "appKey": app_key,
        "suite": "WOP-RSA3072-SHA256",
        "merchantPrivateKey": vec_keys["rsa3072"]["privatePkcs8B64"],
        "platformPublicKey": vec_keys["rsa3072"]["publicSpkiB64"],
        "serverRoot": "https://gw.example.com/gateway",
        "expiredSeconds": 1800,
        "httpClient": {
            "connectTimeout": 10000,
            "readTimeout": 30000,
            "maxRetryCount": 3,
        },
    }


class ConfigLoaderCacheMachine(RuleBasedStateMachine):
    """模型：缓存键 = 规范化路径；命中返回同一对象，clear_cache 后重读磁盘。"""

    def __init__(self, vec_keys, base_dir):
        super().__init__()
        self.vec_keys = vec_keys
        self.paths = [Path(base_dir) / "a.json", Path(base_dir) / "b.json"]
        self.payloads = {}
        self.cache = {}
        clear_cache()
        os.environ.pop(CONFIG_FILE_ENV, None)
        os.environ.pop(CONFIG_FILE_OVERRIDE_ENV, None)
        for path in self.paths:
            self._write(path, "app_alpha")

    def _write(self, path, app_key):
        path.write_text(
            json.dumps(_config_payload(self.vec_keys, app_key)), encoding="utf-8"
        )
        self.payloads[path] = app_key

    @rule(idx=st.integers(0, 1), app_key=st.sampled_from(["app_alpha", "app_beta", "app_gamma"]))
    def overwrite_file(self, idx, app_key):
        self._write(self.paths[idx], app_key)

    @rule(idx=st.integers(0, 1))
    def delete_file(self, idx):
        self.paths[idx].unlink(missing_ok=True)

    @rule()
    def clear_loader_cache(self):
        clear_cache()
        self.cache.clear()

    @rule(
        idx=st.integers(0, 1),
        source=st.sampled_from(["path", "str", "default_override", "default_env"]),
    )
    def read_config(self, idx, source):
        path = self.paths[idx]
        key = "file:%s" % path.resolve()
        cached = key in self.cache
        try:
            if source == "path":
                actual = load(path)
            elif source == "str":
                actual = load(str(path))
            elif source == "default_override":
                os.environ.pop(CONFIG_FILE_ENV, None)
                os.environ[CONFIG_FILE_OVERRIDE_ENV] = str(path)
                actual = load_default()
            else:
                os.environ.pop(CONFIG_FILE_OVERRIDE_ENV, None)
                os.environ[CONFIG_FILE_ENV] = str(path)
                actual = load_default()
        except ConfigurationError:
            assert not cached and not path.is_file()
            return
        if cached:
            expected, loaded_app_key = self.cache[key]
            assert actual is expected
            assert actual.app_key == loaded_app_key
        else:
            assert path.is_file()
            assert actual.app_key == self.payloads[path]
            self.cache[key] = (actual, actual.app_key)


def test_config_loader_cache_state_machine(vec_keys, tmp_path):
    clear_cache()
    try:
        run_state_machine_as_test(
            lambda: ConfigLoaderCacheMachine(vec_keys, tmp_path),
            settings=settings(
                deadline=None,
                max_examples=12,
                stateful_step_count=10,
                derandomize=True,
                # 关闭 shrink：变异体失败时避免长序列收缩拖过 mutmut 超时阈值
                phases=[Phase.explicit, Phase.generate],
            ),
        )
    finally:
        clear_cache()
        os.environ.pop(CONFIG_FILE_ENV, None)
        os.environ.pop(CONFIG_FILE_OVERRIDE_ENV, None)
