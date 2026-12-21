# -*- coding: utf-8 -*-
"""Failover：候选集、仅 pre-send 重试、K22 耗尽消息（config-spec §7.3）。"""
import pytest

from wop_sdk.client import WopClient
from wop_sdk.config._models import HttpClientSettings, WopSdkConfig
from wop_sdk.errors import ConfigurationError, WopGatewayResponseError
from wop_sdk.transports import HttpResponse, TransportFailure, failover_candidates
from helpers import MALFORMED_CREDENTIAL_URLS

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
        if isinstance(step, HttpResponse):
            return step  # 非 2xx 响应也按投递结果返回，模拟真实传输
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


def test_candidates_dedup_equivalent_host_forms():
    """host 大小写/显式默认端口不同仍是同一台网关：不得各占一次重试预算。"""
    assert failover_candidates("https://GW.example.com:443/gateway", ("https://gw.example.com/gateway",)) == [
        "https://GW.example.com:443/gateway"
    ]


def test_candidates_dedup_http_explicit_default_port():
    """http 显式默认端口 80 与省略等价（与 https:443 同口径）。"""
    assert failover_candidates(
        "http://GW.example.com:80/gateway", ("http://gw.example.com/gateway",)
    ) == ["http://GW.example.com:80/gateway"]


def test_candidates_keep_non_default_port_distinct():
    """非默认端口是不同端点，必须保留。"""
    assert failover_candidates(PRIMARY, ("https://primary.example.com:8443/gateway",)) == [
        PRIMARY,
        "https://primary.example.com:8443/gateway",
    ]


def test_candidates_skips_empty_values():
    assert failover_candidates(PRIMARY, ("", BACKUP1)) == [PRIMARY, BACKUP1]


# ---------------- 切换行为 ----------------


def test_switches_to_first_backup_on_connect_failure(vec_keys):
    transport = ScriptedTransport([connect_failure(), "ok"])
    WopClient.from_config(_config(vec_keys, transport)).execute("POST", "/v1/order", b'{"a":1}')

    assert transport.urls == [PRIMARY + "/v1/order", BACKUP1 + "/v1/order"]


def test_httpx_connect_timeout_switches_to_backup(vec_keys, monkeypatch):
    """httpx ConnectTimeout 归 connect：首台连接超时切备用并成功（§7.3）。"""
    import sys
    import types

    from wop_sdk.transports.httpx_transport import HttpxTransport

    calls = []

    class _Stream:
        status_code = 200
        headers = {}

        def iter_bytes(self, chunk_size=None):
            yield b""

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return False

    class _Client:
        def stream(self, method, url, headers=None, content=None, **kwargs):
            calls.append(url)
            if len(calls) == 1:
                raise type("ConnectTimeout", (Exception,), {})()
            return _Stream()

        def close(self):
            pass

    fake_mod = types.ModuleType("httpx")
    fake_mod.Timeout = lambda **kwargs: None
    fake_mod.Client = lambda **kwargs: _Client()
    monkeypatch.setitem(sys.modules, "httpx", fake_mod)

    WopClient.from_config(_config(vec_keys, HttpxTransport())).execute(
        "POST", "/v1/order", b'{"a":1}'
    )

    assert calls == [PRIMARY + "/v1/order", BACKUP1 + "/v1/order"]


def test_requests_connect_timeout_switches_to_backup(vec_keys, monkeypatch):
    """requests ConnectTimeout 归 connect：首台连接超时切备用并成功（§7.3）。"""
    import sys
    import types

    from wop_sdk.transports.requests_transport import RequestsTransport

    calls = []

    class _Resp:
        status_code = 200
        headers = {}

        def iter_content(self, chunk_size=None):
            yield b""

        def close(self):
            pass

    class _Session:
        def request(self, method, url, headers=None, data=None, stream=False, **kwargs):
            calls.append(url)
            if len(calls) == 1:
                raise type("ConnectTimeout", (Exception,), {})()
            return _Resp()

        def close(self):
            pass

    fake_mod = types.ModuleType("requests")
    fake_mod.Session = lambda: _Session()
    monkeypatch.setitem(sys.modules, "requests", fake_mod)

    WopClient.from_config(_config(vec_keys, RequestsTransport())).execute(
        "POST", "/v1/order", b'{"a":1}'
    )

    assert calls == [PRIMARY + "/v1/order", BACKUP1 + "/v1/order"]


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


def test_http_500_is_not_retried(vec_keys):
    """任何 HTTP 状态码都不可重试：首台 500 直接上抛，不切备用。"""
    transport = ScriptedTransport([HttpResponse(500, {}, b"boom")])

    with pytest.raises(WopGatewayResponseError) as exc:
        WopClient.from_config(_config(vec_keys, transport)).execute("POST", "/v1/order", b'{"a":1}')

    assert len(transport.urls) == 1
    assert exc.value.category == "system"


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
    """耗尽错误必须保留**最后一次**尝试的异常（而非首次）。"""
    first = connect_failure("first one")
    last = connect_failure("last one")
    transport = ScriptedTransport([first, last])

    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(
            _config(vec_keys, transport, max_retry_count=99)
        ).execute("POST", "/v1/order", b'{"a":1}')

    assert exc.value.cause is last
    assert exc.value.cause is not first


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
    assert exc.value is transport.script[0]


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

    assert exc.value is transport.script[0]
    assert "网关地址不可用" not in str(exc.value)
    assert transport.urls == [PRIMARY + "/v1/order"]

# ---------------- 候选间 Host 头与请求级覆盖 ----------------


def test_backup_candidate_drops_caller_host_header(vec_keys):
    """切备用时去掉调用方显式 Host：否则虚拟主机路由会把请求送回主网关。"""
    seen = []

    class Recorder:
        def send(self, method, url, headers, body):
            seen.append((url, dict(headers)))
            if len(seen) == 1:
                raise connect_failure()
            return HttpResponse(200, {}, b"")

    client = WopClient.from_config(_config(vec_keys, Recorder()))
    draft = client.build_request(
        "POST",
        "/v1/order",
        b'{"a":1}',
        expired_seconds=1800,
        extra_headers={"Host": "primary.example.com"},
    )
    client._send_with_failover(draft)

    assert len(seen) == 2
    # 首投打主网关且保留调用方 Host；切备用后 URL 为备用地址且 Host 已剥离
    assert seen[0] == (PRIMARY + "/v1/order", {**seen[0][1], "host": "primary.example.com"})
    assert seen[1][0] == BACKUP1 + "/v1/order"
    assert "host" not in seen[1][1]


def test_without_host_header_returns_self_when_absent(vec_keys):
    client = WopClient.from_config(_config(vec_keys, ScriptedTransport(["ok"])))
    draft = client.build_request("POST", "/v1/order", b'{"a":1}', expired_seconds=1800)
    from wop_sdk.client import _without_host_header

    assert _without_host_header(draft) is draft


def test_max_retry_count_must_be_integer(vec_keys):
    """小数上限会让整数计数器多放行一次尝试（1.5 → 试 3 台）。"""
    with pytest.raises(ConfigurationError):
        _config(vec_keys, ScriptedTransport(["ok"]), max_retry_count=1.5)


def test_max_retry_count_negative_rejected(vec_keys):
    """负数上限在构造期即拒（§7.3：maxRetryCount 须为非负整数）。"""
    with pytest.raises(ConfigurationError):
        _config(vec_keys, ScriptedTransport(["ok"]), max_retry_count=-1)


def test_max_retry_count_none_and_str_rejected(vec_keys):
    """类型检查先于数值比较：None/"3" 抛 ConfigurationError 而非 TypeError。"""
    for bad in (None, "3"):
        with pytest.raises(ConfigurationError):
            _config(vec_keys, ScriptedTransport(["ok"]), max_retry_count=bad)


def test_empty_candidates_raises_configuration_error(vec_keys):
    """直接构造空 server_root：候选集为空抛 ConfigurationError 而非 IndexError。"""
    config = WopSdkConfig(
        app_key="app_001",
        suite=RSA_REQ,
        merchant_private_key=vec_keys["rsa3072"]["privatePkcs8B64"],
        platform_public_key=vec_keys["rsa3072"]["publicSpkiB64"],
        server_root="",
        backup_server_roots=(),
        transport=ScriptedTransport(["ok"]),
    )
    client = WopClient.from_config(config)

    with pytest.raises(ConfigurationError, match="候选集为空"):
        client._send_with_failover(client.build_request("POST", "/v1/order", b'{"a":1}'))
    assert client._transport.urls == []


# ---------------- 请求级 server_root 覆盖（§6.1/K3，§7.3） ----------------

OVERRIDE = "https://override.example.com/gateway/"


def test_override_targets_override_once(vec_keys):
    """覆盖生效：transport 只收到归一化后的覆盖地址（去尾 /），一次投递。"""
    transport = ScriptedTransport(["ok"])
    WopClient.from_config(_config(vec_keys, transport)).execute(
        "POST", "/v1/order", b'{"a":1}', server_root=OVERRIDE
    )

    assert transport.urls == ["https://override.example.com/gateway/v1/order"]


def test_override_disables_failover(vec_keys):
    """覆盖关闭 Failover：连接失败不切备用、无 K22 包装，异常原样上抛。"""
    transport = ScriptedTransport([connect_failure()])
    with pytest.raises(TransportFailure) as exc:
        WopClient.from_config(_config(vec_keys, transport)).execute(
            "POST", "/v1/order", b'{"a":1}', server_root=OVERRIDE
        )

    assert transport.urls == ["https://override.example.com/gateway/v1/order"]
    assert exc.value is transport.script[0]
    assert "网关地址不可用" not in str(exc.value)


@pytest.mark.parametrize(
    "bad",
    [
        "http://override.example.com/gateway",
        "https://override.example.com/gateway?a=1",
        "https://override.example.com/gateway#f",
        "override.example.com",
        "https://override.example.com:abc/gateway",
        "https://u:p@override.example.com/gateway",
        "https://:@override.example.com/gateway",
    ],
)
def test_override_invalid_rejected(vec_keys, bad):
    """非法覆盖调用期即拒（与加载期同口径），零投递。"""
    transport = ScriptedTransport(["ok"])
    client = WopClient.from_config(_config(vec_keys, transport))

    with pytest.raises(ConfigurationError):
        client.execute("POST", "/v1/order", b'{"a":1}', server_root=bad)

    assert transport.urls == []


@pytest.mark.parametrize("url,expect", [
    ("https://user:pw@override.example.com/gateway", "serverRoot 不得含 user-info: override.example.com"),
    ("https://:@override.example.com/gateway", "serverRoot 不得含 user-info: override.example.com"),
    ("http://user:pw@override.example.com/gateway", "serverRoot 须为 HTTPS 绝对 URL: http://override.example.com/gateway"),
])
def test_override_reject_message_strips_credentials(vec_keys, url, expect):
    """请求级覆盖拒绝消息不回显凭据：user-info 只报 host，其余剥离 user-info，零投递。"""
    transport = ScriptedTransport(["ok"])
    client = WopClient.from_config(_config(vec_keys, transport))

    with pytest.raises(ConfigurationError) as exc:
        client.execute("POST", "/v1/order", b'{"a":1}', server_root=url)

    assert str(exc.value) == expect
    assert "user:pw" not in str(exc.value)
    assert transport.urls == []


@pytest.mark.parametrize("url,category", MALFORMED_CREDENTIAL_URLS)
def test_override_malformed_credentials_zero_delivery(vec_keys, url, category):
    """解析不出 host 的带凭据畸形地址：只报类别，零投递。"""
    transport = ScriptedTransport(["ok"])
    client = WopClient.from_config(_config(vec_keys, transport))

    with pytest.raises(ConfigurationError) as exc:
        client.execute("POST", "/v1/order", b'{"a":1}', server_root=url)

    assert str(exc.value) == f"serverRoot {category}"
    assert "user:pw" not in str(exc.value)
    assert transport.urls == []


@pytest.mark.parametrize("blank", ["", "   "])
def test_override_blank_means_unset(vec_keys, blank):
    """trim 后空白 = 未覆盖：候选集仍为主 + 备用（§6.2 字段合并口径）。"""
    transport = ScriptedTransport([connect_failure(), "ok"])
    WopClient.from_config(_config(vec_keys, transport)).execute(
        "POST", "/v1/order", b'{"a":1}', server_root=blank
    )

    assert transport.urls == [PRIMARY + "/v1/order", BACKUP1 + "/v1/order"]


def test_custom_transport_receives_full_override(vec_keys):
    """自定义 transport（仅实现单参 send）也收到完整覆盖 URL（§7.3:401）。"""
    urls = []

    class BareTransport:
        def send(self, method, url, headers, body):
            urls.append(url)
            return HttpResponse(200, {}, b"")

    WopClient.from_config(_config(vec_keys, BareTransport())).execute(
        "POST", "/v1/order", b'{"a":1}', server_root=OVERRIDE
    )

    assert urls == ["https://override.example.com/gateway/v1/order"]


def test_override_built_once_and_byte_identical(vec_keys, monkeypatch):
    """覆盖笔只构建一次签名请求，且与不覆盖笔逐字节等价（签名覆盖 path 不含 host）。"""
    import wop_sdk.client as client_mod

    monkeypatch.setattr(client_mod, "_now_ms", lambda: 1700000000000)
    monkeypatch.setattr(client_mod, "request_id_generator", lambda: "req-fixed")

    orig_build = client_mod.WopClient.build_request
    built = []
    monkeypatch.setattr(
        client_mod.WopClient,
        "build_request",
        lambda self, *a, **k: (built.append(1), orig_build(self, *a, **k))[1],
    )

    seen = []

    class Recorder:
        def send(self, method, url, headers, body):
            seen.append((url, dict(headers), body))
            return HttpResponse(200, {}, b"")

    client = WopClient.from_config(_config(vec_keys, Recorder()), csprng=lambda n: bytes(range(n)))
    client.execute("POST", "/v1/order", b'{"a":1}', server_root=OVERRIDE)
    client.execute("POST", "/v1/order", b'{"a":1}')

    assert len(built) == 2
    assert seen[0][1:] == seen[1][1:]
    assert seen[0][0] == "https://override.example.com/gateway/v1/order"
    assert seen[1][0] == PRIMARY + "/v1/order"


def test_override_none_identical_to_omitted(vec_keys):
    """不覆盖零回归：显式 server_root=None 与省略一致，候选集照旧主 + 备用。"""
    transport = ScriptedTransport([connect_failure(), connect_failure(), "ok"])
    WopClient.from_config(_config(vec_keys, transport)).execute(
        "POST", "/v1/order", b'{"a":1}', server_root=None
    )

    assert transport.urls == [
        PRIMARY + "/v1/order",
        BACKUP1 + "/v1/order",
        BACKUP2 + "/v1/order",
    ]


def test_override_rejects_unknown_kwargs(vec_keys):
    """未知 kwargs 由签名拒绝（最小面：只收 server_root）。"""
    client = WopClient.from_config(_config(vec_keys, ScriptedTransport(["ok"])))

    with pytest.raises(TypeError):
        client.execute(
            "POST", "/v1/order", b'{"a":1}', serverRoot="https://override.example.com/gateway"
        )
