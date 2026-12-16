# -*- coding: utf-8 -*-
"""Failover：候选集、仅 pre-send 重试、K22 耗尽消息（config-spec §7.3）。"""
import pytest

from wop_sdk.client import WopClient
from wop_sdk.config._models import HttpClientSettings, WopSdkConfig
from wop_sdk.errors import ConfigurationError
from wop_sdk.transports import HttpResponse, TransportFailure, failover_candidates

RSA_REQ = "WOP-RSA3072-SHA256"
PRIMARY = "https://primary.example.com/gateway"
BACKUP1 = "https://backup1.example.com/gateway"
BACKUP2 = "https://backup2.example.com/gateway"


class ScriptedTransport:
    """按脚本应答：'ok' 返回 200，否则抛给定异常；记录每次投递的 URL。"""

    def __init__(self, script):
        self.script = script
        self.urls = []
        self._index = 0

    def send(self, method, url, headers, body):
        self.urls.append(url)
        step = self.script[min(self._index, len(self.script) - 1)]
        self._index += 1
        if step == "ok":
            return HttpResponse(200, {}, b"")
        raise step


def connect_failure(msg="connect refused"):
    return TransportFailure(msg, phase="connect")


def sent_failure(msg="read timeout"):
    return TransportFailure(msg, phase="sent")


def _config(vec_keys, transport, max_retry_count=3):
    return (
        WopSdkConfig.builder()
        .app_key("app_001")
        .suite(RSA_REQ)
        .merchant_private_key(vec_keys["rsa3072"]["privatePkcs8B64"])
        .platform_public_key(vec_keys["rsa3072"]["publicSpkiB64"])
        .server_root(PRIMARY)
        .backup_server_roots((BACKUP1, BACKUP2))
        .http_client(
            HttpClientSettings(
                connect_timeout=10_000, read_timeout=30_000, max_retry_count=max_retry_count
            )
        )
        .transport(transport)
        .build()
    )


# ---------------- 候选集 ----------------


def test_candidates_primary_first_then_ordered_backups():
    assert failover_candidates(PRIMARY, (BACKUP1, BACKUP2)) == [PRIMARY, BACKUP1, BACKUP2]


def test_candidates_deduplicated_preserving_order():
    """主网关与备用重复、备用之间重复 → 去重且顺序不变。"""
    assert failover_candidates(PRIMARY, (PRIMARY, BACKUP1, BACKUP1)) == [PRIMARY, BACKUP1]


def test_candidates_trailing_slash_deduped():
    """尾斜杠归一后去重：同一台网关不应被当成两个候选。"""
    assert failover_candidates(PRIMARY + "/", (PRIMARY,)) == [PRIMARY]


def test_candidates_skips_empty_values():
    assert failover_candidates(PRIMARY, ("", BACKUP1)) == [PRIMARY, BACKUP1]


# ---------------- 切换行为 ----------------


def test_switches_to_first_backup_on_connect_failure(vec_keys):
    transport = ScriptedTransport([connect_failure(), "ok"])
    WopClient.from_config(_config(vec_keys, transport)).execute("POST", "/v1/order", b'{"a":1}')

    assert transport.urls == [PRIMARY + "/v1/order", BACKUP1 + "/v1/order"]


def test_switches_through_to_third_candidate(vec_keys):
    transport = ScriptedTransport([connect_failure(), connect_failure(), "ok"])
    WopClient.from_config(_config(vec_keys, transport)).execute("POST", "/v1/order", b'{"a":1}')

    assert transport.urls == [
        PRIMARY + "/v1/order",
        BACKUP1 + "/v1/order",
        BACKUP2 + "/v1/order",
    ]


def test_signed_headers_identical_across_candidates(vec_keys):
    """签名覆盖 path 而非 host：三台收到同一份签名头。"""
    seen = []

    def send(method, url, headers, body):
        seen.append(dict(headers))
        if len(seen) < 3:
            raise connect_failure()
        return HttpResponse(200, {}, b"")

    class Recorder:
        def send(self, method, url, headers, body):
            return send(method, url, headers, body)

    WopClient.from_config(_config(vec_keys, Recorder())).execute("POST", "/v1/order", b'{"a":1}')

    assert len(seen) == 3
    assert seen[0]["x-wop-sign"] == seen[1]["x-wop-sign"] == seen[2]["x-wop-sign"]


# ---------------- 不可重试（K4） ----------------


def test_read_timeout_is_not_retried(vec_keys):
    transport = ScriptedTransport([sent_failure("read timeout"), "ok"])

    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(_config(vec_keys, transport)).execute(
            "POST", "/v1/order", b'{"a":1}'
        )

    assert exc.value.phase == "sent"
    assert transport.urls == [PRIMARY + "/v1/order"]


def test_sdk_error_is_not_retried(vec_keys):
    """协议类 / 配置类错误原样上抛，不切换。"""
    calls = []

    class Failing:
        def send(self, method, url, headers, body):
            calls.append(url)
            raise ConfigurationError("坏配置")

    with pytest.raises(ConfigurationError):
        WopClient.from_config(_config(vec_keys, Failing())).execute(
            "POST", "/v1/order", b'{"a":1}'
        )

    assert len(calls) == 1


# ---------------- 尝试上限与耗尽消息（K22） ----------------


def test_max_retry_one_tries_two_and_reports_limit(vec_keys):
    transport = ScriptedTransport([connect_failure()])

    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(_config(vec_keys, transport, max_retry_count=1)).execute(
            "POST", "/v1/order", b'{"a":1}'
        )

    assert len(transport.urls) == 2
    assert str(exc.value) == "网关地址不可用（已尝试 2 个，已达重试上限 1）"
    assert exc.value.category == "system"


def test_max_retry_zero_does_not_switch(vec_keys):
    transport = ScriptedTransport([connect_failure()])

    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(_config(vec_keys, transport, max_retry_count=0)).execute(
            "POST", "/v1/order", b'{"a":1}'
        )

    assert len(transport.urls) == 1
    # 仍有未尝试候选 → 报上限档
    assert str(exc.value) == "网关地址不可用（已尝试 1 个，已达重试上限 0）"


def test_all_candidates_exhausted_message(vec_keys):
    transport = ScriptedTransport([connect_failure()])

    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(_config(vec_keys, transport, max_retry_count=99)).execute(
            "POST", "/v1/order", b'{"a":1}'
        )

    assert len(transport.urls) == 3
    assert str(exc.value) == "全部网关地址不可用（已尝试 3 个）"


def test_exhausted_error_keeps_last_cause(vec_keys):
    last = connect_failure("last one")
    transport = ScriptedTransport([last])

    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(_config(vec_keys, transport, max_retry_count=99)).execute(
            "POST", "/v1/order", b'{"a":1}'
        )

    assert exc.value.cause is last


# ---------------- 无备用时行为不变 ----------------


def test_no_backup_roots_single_attempt(vec_keys):
    transport = ScriptedTransport([TransportFailure("主网关挂了", phase="connect")])
    config = (
        WopSdkConfig.builder()
        .app_key("app_001")
        .suite(RSA_REQ)
        .merchant_private_key(vec_keys["rsa3072"]["privatePkcs8B64"])
        .platform_public_key(vec_keys["rsa3072"]["publicSpkiB64"])
        .server_root(PRIMARY)
        .transport(transport)
        .build()
    )

    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(config).execute("POST", "/v1/order", b'{"a":1}')

    assert transport.urls == [PRIMARY + "/v1/order"]
    # 无备用 = 不发生 Failover，底层异常原样上抛（与 Java/Go/PHP/.NET 一致）
    assert str(exc.value) == "主网关挂了"


def test_no_backup_connect_failure_not_wrapped(vec_keys):
    """无备用 + 连接失败 → 原始连接错误上抛，不包装成 K22 消息。"""
    transport = ScriptedTransport([TransportFailure("connect refused", phase="connect")])
    config = (
        WopSdkConfig.builder()
        .app_key("app_001")
        .suite(RSA_REQ)
        .merchant_private_key(vec_keys["rsa3072"]["privatePkcs8B64"])
        .platform_public_key(vec_keys["rsa3072"]["publicSpkiB64"])
        .server_root(PRIMARY)
        .transport(transport)
        .build()
    )

    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(config).execute("POST", "/v1/order", b'{"a":1}')

    assert str(exc.value) == "connect refused"
    assert "网关地址不可用" not in str(exc.value)
    assert transport.urls == [PRIMARY + "/v1/order"]
