# -*- coding: utf-8 -*-
"""请求体编码保真（wop-specs 附录 O6）：V1–V14 断言 wire body 的线上字节，差分用例对照 json.dumps。"""
import enum
import hashlib
import io
import json
import math
import sys
import threading
from collections import OrderedDict, defaultdict, namedtuple
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone, tzinfo
from decimal import Decimal
from unittest.mock import Mock

import pytest

import wop_sdk.client as client_mod
from helpers import _valid_config_dict
from wop_sdk import body_json
from wop_sdk.client import WopClient
from wop_sdk.config._parser import parse_config_json
from wop_sdk.errors import ConfigurationError
from wop_sdk.transports import HttpResponse

PATH = "/gateway/order.create"
_PLUS8 = timezone(timedelta(hours=8))
_UTC = timezone.utc
_WHITELIST_MESSAGE = "body 仅接受 bytes/str/dataclass/dict/list/tuple/Decimal/datetime/date"


@dataclass
class _Refund:
    amount: Decimal
    requested_at: datetime
    business_date: date


class _Kind(enum.IntEnum):
    A = 1
    B = 2


class _Str(str):
    pass


class _NoOffset(tzinfo):
    def utcoffset(self, dt):
        return None


class _NoExpandDecimal(Decimal):
    """一被平铺展开（format(value, "f")）就失败：指数越界的 Decimal 不得走到展开这一步。"""

    def __format__(self, format_spec):
        if format_spec == "f":
            raise AssertionError("Decimal 被平铺展开")
        return super().__format__(format_spec)


_Pair = namedtuple("_Pair", "first second")
_INT_DIGIT_LIMIT = 10 ** 4300


class _SpyTransport:
    """记录型传输：每次网络 IO 追加一条记录，响应原样回显请求。"""

    def __init__(self) -> None:
        self.calls = []

    def send(self, method, url, headers, body):
        self.calls.append((method, url, headers, body))
        return HttpResponse(200, headers, body)


def _list_cycle():
    node = []
    node.append(node)
    return node


def _dict_cycle():
    node = {}
    node["self"] = node
    return node


def _tuple_cycle():
    holder = []
    node = (holder,)
    holder.append(node)
    return node


def _closure():
    captured = 1
    return lambda: captured


_VECTORS = [
    pytest.param(datetime(2026, 12, 15, 17, 0, 0, tzinfo=_PLUS8), b'{"v":"2026-12-15 17:00:00"}', id="V1"),
    pytest.param(
        datetime(2026, 12, 15, 17, 0, 0, 123000, tzinfo=_PLUS8), b'{"v":"2026-12-15 17:00:00.123"}', id="V2"
    ),
    # datetime 精度到微秒：纳秒尾数 789 在进入 SDK 之前已截断
    pytest.param(
        datetime(2026, 12, 15, 17, 0, 0, 123456, tzinfo=_PLUS8), b'{"v":"2026-12-15 17:00:00.123"}', id="V3"
    ),
    pytest.param(datetime(2026, 12, 15, 9, 0, 0, tzinfo=_UTC), b'{"v":"2026-12-15 17:00:00"}', id="V4"),
    pytest.param(
        datetime(2026, 12, 15, 4, 0, 0, tzinfo=timezone(timedelta(hours=-5))),
        b'{"v":"2026-12-15 17:00:00"}',
        id="V5",
    ),
    pytest.param(datetime(2026, 12, 15, 20, 0, 0, tzinfo=_UTC), b'{"v":"2026-12-16 04:00:00"}', id="V6"),
    pytest.param(date(2026, 12, 15), b'{"v":"2026-12-15"}', id="V7"),
    pytest.param(Decimal("1.10"), b'{"v":1.10}', id="V8"),
    pytest.param(Decimal("0.0000001"), b'{"v":0.0000001}', id="V9"),
    pytest.param(Decimal("1E+21"), b'{"v":1000000000000000000000}', id="V10"),
    pytest.param(1234567890123456789, b'{"v":1234567890123456789}', id="V11"),
]

_UNSUPPORTED_VALUES = [
    pytest.param(object(), id="plain-object"),
    pytest.param({1, 2}, id="set"),
    pytest.param(frozenset({1}), id="frozenset"),
    pytest.param(b"bytes", id="bytes"),
    pytest.param(bytearray(b"bytes"), id="bytearray"),
    pytest.param(memoryview(b"bytes"), id="memoryview"),
    pytest.param(complex(1, 2), id="complex"),
    pytest.param(time(12, 30), id="time"),
    pytest.param(timedelta(seconds=1), id="timedelta"),
    pytest.param(range(3), id="range"),
    pytest.param(_closure(), id="closure"),
    pytest.param(iter([1]), id="iterator"),
    pytest.param(threading.Lock(), id="lock"),
    pytest.param(io.BytesIO(b"x"), id="open-stream"),
]
# bytes 顶层按原文直传，不属于拒绝清单
_TOP_LEVEL_UNSUPPORTED = [case for case in _UNSUPPORTED_VALUES if not isinstance(case.values[0], bytes)]

_WALL_CLOCKS = [
    pytest.param(datetime(2026, 12, 15, 17, 0, 0), b'{"v":"2026-12-15 17:00:00"}', id="naive"),
    pytest.param(datetime(2026, 12, 15, 17, 0, 0, 123456), b'{"v":"2026-12-15 17:00:00.123"}', id="naive-sub-second"),
    pytest.param(datetime(2026, 12, 15, 17, 0, 0, 999), b'{"v":"2026-12-15 17:00:00.000"}', id="sub-millisecond"),
    pytest.param(
        datetime(2026, 12, 15, 20, 0, 0, 999999, tzinfo=_UTC),
        b'{"v":"2026-12-16 04:00:00.999"}',
        id="aware-sub-millisecond-truncated",
    ),
    pytest.param(datetime(1, 1, 1, 0, 0, 1), b'{"v":"0001-01-01 00:00:01"}', id="year-padded"),
    pytest.param(date(999, 12, 31), b'{"v":"0999-12-31"}', id="date-year-padded"),
    pytest.param(
        datetime(2026, 12, 15, 17, 0, 0, tzinfo=_NoOffset()),
        b'{"v":"2026-12-15 17:00:00"}',
        id="tzinfo-without-offset-is-naive",
    ),
]

_NON_FINITE = [float("nan"), float("inf"), float("-inf")]
_NON_FINITE_DECIMAL = [Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"), Decimal("-Infinity")]

_SHARED = [1, {"k": "v"}]

_JSON_COMPATIBLE = {
    "null": None,
    "bool": [True, False],
    "big-int": [123456789012345678901234567890, -123456789012345678901234567890],
    "float": [0.1, 2.0, 1e16, 1e17, -0.0, 1e-7, 5e-324, sys.float_info.max],
    "unicode": "中文·äöü·⟶·\u2028\u2029",
    "escapes": 'q"b\\/\n\r\t\b\f\x00\x01\x1f\x7f',
    "emoji": "😀 👨‍👩‍👧‍👦 🇨🇳",
    "lone-surrogates": "\U0001f600😀\ud800a\udfff",
    "non-ascii-keys": {"中文键": "值", "ключ": "значение"},
    "mixed-keys": {"s": "str", 2: "int", 1.5: "float", True: "bool", None: "null"},
    "coerced-duplicate-keys": {1: "a", "1": "b"},
    "subclass-scalars": [_Str("sub"), _Kind.B, 2],
    "ordered-dict": OrderedDict([("b", 1), ("a", 2)]),
    "default-dict": defaultdict(int, {"a": 1}),
    "namedtuple": _Pair(1, "二"),
    "int-enum-key": {_Kind.B: "value"},
    "empty-containers": [{}, [], (), {"a": {}}, [[]]],
    "nested": {"a": [1, (2, {"b": [3, (4, {"c": None})]})], "d": {"e": [[[]]]}},
    "shared-reference": [_SHARED, {"again": _SHARED}],
}
_UTF8_SAFE = {name: value for name, value in _JSON_COMPATIBLE.items() if name != "lone-surrogates"}


@pytest.fixture(scope="module")
def rsa_client(vec_keys):
    config = parse_config_json(json.dumps(_valid_config_dict(vec_keys)))
    return WopClient.from_config(config, csprng=lambda n: b"\x5a" * n)


@pytest.fixture
def sent(rsa_client, monkeypatch):
    """把 rsa_client 的传输换成记录型传输，返回网络 IO 记录表。"""
    transport = _SpyTransport()
    monkeypatch.setattr(rsa_client, "_transport", transport)
    return transport.calls


def _record_sign_calls(monkeypatch):
    """把 client 模块的 sign 换成记录型包装，返回签名调用记录表。"""
    real_sign = client_mod.sign
    sign_calls = []

    def recording_sign(*args, **kwargs):
        sign_calls.append(args)
        return real_sign(*args, **kwargs)

    monkeypatch.setattr(client_mod, "sign", recording_sign)
    return sign_calls


def _assert_rejected(rsa_client, monkeypatch, sent, body, message):
    """断言 body 在签名与网络 IO 之前以配置类错误被拒。"""
    sign_calls = _record_sign_calls(monkeypatch)
    with pytest.raises(ConfigurationError, match=message) as exc:
        rsa_client.execute("POST", PATH, body)
    assert exc.value.category == "configuration"
    assert not sign_calls
    assert not sent


def _stdlib_dumps(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _wire(rsa_client, value):
    return rsa_client.build_request("POST", PATH, {"v": value}).wire_body


class TestCrossLanguageVectors:
    @pytest.mark.parametrize(("value", "wire"), _VECTORS)
    def test_vector_lands_on_wire(self, rsa_client, value, wire):
        draft = rsa_client.build_request("POST", PATH, {"v": value})
        assert draft.wire_body == wire
        assert draft.headers["x-wop-content-digest"] == "sha-256 " + hashlib.sha256(wire).hexdigest()

    @pytest.mark.parametrize("value", [0.1, -0.0, 1e-7, 5e-324, sys.float_info.max, 1e21], ids=repr)
    def test_binary_float_round_trips(self, rsa_client, value):
        """V13：二进制浮点只断言往返读回相等，不断言字节。"""
        loaded = json.loads(_wire(rsa_client, value))["v"]
        assert loaded == value
        assert math.copysign(1, loaded) == math.copysign(1, value)


class TestMatchesStdlibJson:
    @pytest.mark.parametrize("value", list(_JSON_COMPATIBLE.values()), ids=list(_JSON_COMPATIBLE))
    def test_text_equals_json_dumps(self, value):
        assert body_json.dumps(value) == _stdlib_dumps(value)

    @pytest.mark.parametrize("value", list(_UTF8_SAFE.values()), ids=list(_UTF8_SAFE))
    def test_wire_bytes_equal_json_dumps(self, rsa_client, value):
        assert _wire(rsa_client, value) == ('{"v":' + _stdlib_dumps(value) + "}").encode("utf-8")


class TestDateTimeWallClock:
    @pytest.mark.parametrize(("value", "wire"), _WALL_CLOCKS)
    def test_wall_clock_text(self, rsa_client, value, wire):
        assert _wire(rsa_client, value) == wire


class TestNumericBounds:
    """数值规模上界：Decimal 指数绝对值 ≤ 9999，int 十进制位数 ≤ 4300。"""

    @pytest.mark.parametrize(
        ("text", "wire"),
        [
            pytest.param("1E+9999", b'{"v":1' + b"0" * 9999 + b"}", id="exp+9999"),
            pytest.param("1E-9999", b'{"v":0.' + b"0" * 9998 + b"1}", id="exp-9999"),
        ],
    )
    def test_decimal_exponent_at_bound_encodes(self, rsa_client, text, wire):
        assert _wire(rsa_client, Decimal(text)) == wire

    @pytest.mark.parametrize(
        "text", ["1E+10000", "1E-10000", "1E+1000000", "1E+1000000000", "0E+10000"], ids=repr
    )
    def test_decimal_exponent_over_bound_rejected_without_expansion(self, rsa_client, monkeypatch, sent, text):
        body = {"v": _NoExpandDecimal(text)}
        _assert_rejected(rsa_client, monkeypatch, sent, body, "body JSON 编码失败：Decimal 指数")

    @pytest.mark.parametrize("text", ["1E+10000", "1E-10000", "1E+1000000", "0E+10000"], ids=repr)
    def test_decimal_exponent_over_bound_rejected(self, rsa_client, monkeypatch, sent, text):
        value = Decimal(text)
        for body in (value, {"v": value}):
            _assert_rejected(rsa_client, monkeypatch, sent, body, "body JSON 编码失败：Decimal 指数")

    def test_integer_at_digit_bound_encodes(self, rsa_client):
        limit = _INT_DIGIT_LIMIT - 1
        assert _wire(rsa_client, limit) == b'{"v":' + b"9" * 4300 + b"}"
        assert _wire(rsa_client, -limit) == b'{"v":-' + b"9" * 4300 + b"}"

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(_INT_DIGIT_LIMIT, id="4301-digits"),
            pytest.param(-_INT_DIGIT_LIMIT, id="negative-4301-digits"),
            pytest.param(10 ** 4301, id="4302-digits"),
            pytest.param(-(10 ** 4301), id="negative-4302-digits"),
        ],
    )
    def test_integer_over_digit_bound_rejected(self, rsa_client, monkeypatch, sent, value):
        for body in ({"v": value}, {value: "key"}):
            _assert_rejected(rsa_client, monkeypatch, sent, body, "body JSON 编码失败：整数超过 4300 位")


class TestValueForms:
    def test_dataclass_fields_keep_declared_types(self, rsa_client):
        refund = _Refund(
            amount=Decimal("1.10"),
            requested_at=datetime(2026, 12, 15, 9, 0, tzinfo=_UTC),
            business_date=date(2026, 12, 15),
        )
        draft = rsa_client.build_request("POST", PATH, refund)
        assert draft.wire_body == (
            b'{"amount":1.10,"requested_at":"2026-12-15 17:00:00","business_date":"2026-12-15"}'
        )

    @pytest.mark.parametrize(
        ("body", "wire"),
        [
            pytest.param(Decimal("1.10"), b"1.10", id="decimal"),
            pytest.param(datetime(2026, 12, 15, 17, 0, 0), b'"2026-12-15 17:00:00"', id="datetime"),
            pytest.param(date(2026, 12, 15), b'"2026-12-15"', id="date"),
        ],
    )
    def test_top_level_scalar_is_json_body(self, rsa_client, body, wire):
        draft = rsa_client.build_request("POST", PATH, body)
        assert draft.wire_body == wire
        assert draft.headers["content-type"] == "application/json"

    def test_null_and_empty_containers_stay_faithful(self, rsa_client):
        draft = rsa_client.build_request("POST", PATH, {"a": None, "b": {}, "c": [], "d": ()})
        assert draft.wire_body == b'{"a":null,"b":{},"c":[],"d":[]}'

    def test_shared_reference_encoded_per_occurrence(self, rsa_client):
        shared = [Decimal("1.10")]
        draft = rsa_client.build_request("POST", PATH, [shared, {"again": shared}])
        assert draft.wire_body == b'[[1.10],{"again":[1.10]}]'

    @pytest.mark.parametrize(
        ("value", "wire"),
        [
            pytest.param(OrderedDict([("b", 1), ("a", 2)]), b'{"v":{"b":1,"a":2}}', id="ordered-dict"),
            pytest.param(defaultdict(int, {"a": 1}), b'{"v":{"a":1}}', id="default-dict"),
            pytest.param(_Pair(1, "二"), '{"v":[1,"二"]}'.encode(), id="namedtuple"),
            pytest.param({"k": _Kind.B, "2": _Kind.A}, b'{"v":{"k":2,"2":1}}', id="int-enum-value-and-key"),
        ],
    )
    def test_container_subclasses_keep_wire_bytes(self, rsa_client, value, wire):
        assert _wire(rsa_client, value) == wire


class TestRejectedBeforeSigningAndIo:
    """V12（非有限数值）与 V14（不支持的类型）。"""

    def test_valid_body_signs_then_sends(self, rsa_client, monkeypatch, sent):
        sign_calls = _record_sign_calls(monkeypatch)
        rsa_client.execute("POST", PATH, {"v": Decimal("1.10")})
        assert len(sign_calls) == 1
        assert [call[3] for call in sent] == [b'{"v":1.10}']

    @pytest.mark.parametrize("value", _NON_FINITE + _NON_FINITE_DECIMAL, ids=repr)
    def test_non_finite_number_rejected(self, rsa_client, monkeypatch, sent, value):
        for body in ({"v": value}, [value]):
            _assert_rejected(rsa_client, monkeypatch, sent, body, "body JSON 编码失败：非有限数值")

    @pytest.mark.parametrize("value", _NON_FINITE_DECIMAL, ids=repr)
    def test_top_level_non_finite_decimal_rejected(self, rsa_client, monkeypatch, sent, value):
        _assert_rejected(rsa_client, monkeypatch, sent, value, "body JSON 编码失败：非有限数值")

    @pytest.mark.parametrize("value", _UNSUPPORTED_VALUES)
    def test_nested_unsupported_value_rejected(self, rsa_client, monkeypatch, sent, value):
        for body in ({"v": value}, [value], (value,)):
            _assert_rejected(rsa_client, monkeypatch, sent, body, "body JSON 编码失败：Object of type")

    @pytest.mark.parametrize("value", _TOP_LEVEL_UNSUPPORTED)
    def test_top_level_unsupported_type_rejected(self, rsa_client, monkeypatch, sent, value):
        _assert_rejected(rsa_client, monkeypatch, sent, value, _WHITELIST_MESSAGE)

    @pytest.mark.parametrize(
        "key",
        [
            pytest.param((1, 2), id="tuple"),
            pytest.param(b"k", id="bytes"),
            pytest.param(Decimal("1.10"), id="decimal"),
            pytest.param(datetime(2026, 12, 15), id="datetime"),
        ],
    )
    def test_unsupported_key_rejected(self, rsa_client, monkeypatch, sent, key):
        _assert_rejected(rsa_client, monkeypatch, sent, {key: "v"}, "body JSON 编码失败：keys must be")

    @pytest.mark.parametrize("key", [float("nan"), float("inf"), float("-inf")], ids=repr)
    def test_non_finite_float_key_rejected(self, rsa_client, monkeypatch, sent, key):
        _assert_rejected(rsa_client, monkeypatch, sent, {key: "v"}, "body JSON 编码失败：非有限数值")

    @pytest.mark.parametrize(
        "cycle",
        [
            pytest.param(_list_cycle, id="list"),
            pytest.param(_dict_cycle, id="dict"),
            pytest.param(_tuple_cycle, id="tuple"),
        ],
    )
    def test_circular_reference_rejected(self, rsa_client, monkeypatch, sent, cycle):
        _assert_rejected(rsa_client, monkeypatch, sent, cycle(), "Circular reference detected")

    def test_lone_surrogate_rejected(self, rsa_client, monkeypatch, sent):
        _assert_rejected(rsa_client, monkeypatch, sent, {"v": "a\ud800"}, "body JSON 编码失败")

    def test_raw_text_with_lone_surrogate_rejected(self, rsa_client, monkeypatch, sent):
        _assert_rejected(rsa_client, monkeypatch, sent, '{"v":"a\ud800"}', "body 文本不是合法 UTF-8")

    def test_wall_clock_out_of_range_rejected(self, rsa_client, monkeypatch, sent):
        body = {"v": datetime(9999, 12, 31, 23, 0, tzinfo=_UTC)}
        _assert_rejected(rsa_client, monkeypatch, sent, body, "body JSON 编码失败：.*超出可表示范围")

    def test_nesting_beyond_recursion_limit_rejected(self, rsa_client, monkeypatch, sent):
        body = current = []
        for _ in range(sys.getrecursionlimit() + 100):
            child = []
            current.append(child)
            current = child
        _assert_rejected(rsa_client, monkeypatch, sent, body, "body JSON 编码失败：maximum recursion depth")

    def test_dataclass_inside_container_rejected(self, rsa_client, monkeypatch, sent):
        refund = _Refund(Decimal("1.10"), datetime(2026, 12, 15), date(2026, 12, 15))
        for body in ({"refund": refund}, [refund], (refund,), {"x": [refund]}):
            _assert_rejected(rsa_client, monkeypatch, sent, body, "body JSON 编码失败：Object of type _Refund")

    @pytest.mark.parametrize("error_cls", [MemoryError, OverflowError])
    def test_encoder_resource_error_rejected(self, rsa_client, monkeypatch, sent, error_cls):
        monkeypatch.setattr(body_json, "dumps", Mock(side_effect=error_cls()))
        _assert_rejected(rsa_client, monkeypatch, sent, {"v": 1}, "body JSON 编码失败")
