# -*- coding: utf-8 -*-
"""配置加载链覆盖闭合：parser/loader/validator/builder/transport 发现的负例与边界。

缺口来源：CI 覆盖门禁 91.10% < 98%（_parser 69% / _loader 75% / _validator 77% /
transport_discovery 59%），PR 新增加载链未带测试。本文件按 term-missing 行号逐段闭合。
"""
import json
from pathlib import Path

import pytest

import wop_sdk.transport_discovery as discovery_mod
from wop_sdk.config import _loader as loader_mod
from wop_sdk.config._loader import CONFIG_FILE_ENV, load, load_default
from wop_sdk.config._models import WopSdkConfigBuilder
from wop_sdk.config._parser import parse_config_json
from wop_sdk.config._validator import validate_api_path, validate_gateway_url
from wop_sdk.errors import ConfigurationError
from helpers import MALFORMED_CREDENTIAL_URLS, _valid_config_dict, _write_config


def _raw(vec_keys, **overrides):
    """绕过 parser 的 Raw 快照，直打 validator。"""
    d = _valid_config_dict(vec_keys)
    return {**d, **overrides}


# ---------------- parser：文本与 JSON 结构 ----------------

@pytest.mark.parametrize("text,expect", [
    (None, "空内容"),
    ("  \t\n ", "空文件"),
    ('{"appKey": ', "解析失败"),
    ("[1,2]", "根节点须为对象"),
    ('{"appKey": NaN, "x": 1}', "非法"),
])
def test_parse_config_json_bad_text(text, expect):
    with pytest.raises(ConfigurationError, match=expect):
        parse_config_json(text)


def test_parse_config_json_duplicate_key():
    with pytest.raises(ConfigurationError, match="重复"):
        parse_config_json('{"appKey": "a", "appKey": "b"}')


def test_parse_config_json_bom_stripped(vec_keys):
    text = "﻿" + json.dumps(_valid_config_dict(vec_keys))
    assert parse_config_json(text).app_key == "app_10012481831"


# ---------------- parser：字段类型分支 ----------------

def _mutate(vec_keys, **kv):
    d = _valid_config_dict(vec_keys)
    d.update(kv)
    return json.dumps(d)


@pytest.mark.parametrize("field,bad,expect", [
    ("httpClient", None, None),                      # null → 全默认，成功
    ("httpClient", "x", "httpClient 类型非法"),
    ("httpClient", {"connectTimeout": {"a": 1}}, "不支持更深嵌套"),
    ("backupServerRoots", None, None),               # null → []，成功
    ("backupServerRoots", "x", "须为字符串数组"),
    ("backupServerRoots", [1], "须为字符串"),
    ("expiredSeconds", None, None),                  # null → 默认，成功
    ("expiredSeconds", True, "expiredSeconds"),
    ("expiredSeconds", 1.5, "expiredSeconds"),
    ("expiredSeconds", float("nan"), "类型非法"),
])
def test_parse_config_field_branches(vec_keys, field, bad, expect):
    text = _mutate(vec_keys, **{field: bad})
    if expect is None:
        parse_config_json(text)
    else:
        with pytest.raises(ConfigurationError, match=expect):
            parse_config_json(text)


@pytest.mark.parametrize("field,sub,bad", [
    ("httpClient", "connectTimeout", "x"),
    ("httpClient", "connectTimeout", -1),
    ("httpClient", "readTimeout", 0),
    ("httpClient", "readTimeout", 2.5),
    ("httpClient", "maxRetryCount", -2),
    ("httpClient", "maxRetryCount", False),
    ("httpClient", "connectTimeout", 1.0),           # 整 float 合法 → 成功
    ("httpClient", "maxRetryCount", 0),              # 非负合法 → 成功
])
def test_parse_http_client_scalars(vec_keys, field, sub, bad):
    text = _mutate(vec_keys, **{field: {sub: bad}})
    # readTimeout=0 拒绝（须为正，与 dotnet 口径一致；仅 maxRetryCount 允许 0=禁用重试 §7.3）
    ok = bad == 1.0 or (sub == "maxRetryCount" and bad == 0 and not isinstance(bad, bool))
    if ok:
        parse_config_json(text)
    else:
        with pytest.raises(ConfigurationError, match=sub):
            parse_config_json(text)


# ---------------- validator：必填/越界/URL ----------------

@pytest.mark.parametrize("field", ["appKey", "suite", "merchantPrivateKey", "platformPublicKey", "serverRoot"])
def test_validator_missing_required(vec_keys, field):
    # 空白值穿透 parser 的类型检查，由 validator 必填校验拦截
    d = _valid_config_dict(vec_keys)
    d[field] = "  "
    with pytest.raises(ConfigurationError, match=field):
        parse_config_json(json.dumps(d, ensure_ascii=False))


def test_validator_builder_expired_and_http(vec_keys):
    cfg = parse_config_json(json.dumps(_valid_config_dict(vec_keys)))
    b = WopSdkConfigBuilder().app_key(cfg.app_key).suite(cfg.suite).merchant_private_key(
        cfg.merchant_private_key
    ).platform_public_key(cfg.platform_public_key).server_root(cfg.server_root)
    assert b.server_root("https://x.example.com").backup_server_roots(()).expired_seconds(
        1800
    ).http_client(cfg.http_client).transport(None) is b
    b.build()
    with pytest.raises(ConfigurationError, match="expiredSeconds"):
        WopSdkConfigBuilder().app_key(cfg.app_key).suite(cfg.suite).merchant_private_key(
            cfg.merchant_private_key
        ).platform_public_key(cfg.platform_public_key).server_root(
            cfg.server_root
        ).expired_seconds(-1).build()


@pytest.mark.parametrize("index", [None, 0, 1])
@pytest.mark.parametrize("url,category", MALFORMED_CREDENTIAL_URLS)
def test_builder_malformed_credentials_report_category_only(vec_keys, url, category, index):
    """Builder 的 serverRoot（index=None）与备用网关（下标 0 起）同口径。"""
    cfg = parse_config_json(json.dumps(_valid_config_dict(vec_keys)))
    builder = WopSdkConfigBuilder().app_key(cfg.app_key).suite(cfg.suite).merchant_private_key(
        cfg.merchant_private_key
    ).platform_public_key(cfg.platform_public_key)
    if index is None:
        builder.server_root(url)
        field = "serverRoot"
    else:
        builder.server_root(cfg.server_root).backup_server_roots(
            ("https://gw-backup.example.com/gateway",) * index + (url,)
        )
        field = f"backupServerRoots[{index}]"

    with pytest.raises(ConfigurationError) as exc:
        builder.build()

    assert str(exc.value) == f"{field} {category}"
    assert "user:pw" not in str(exc.value)


@pytest.mark.parametrize("url,expect", [
    (None, "不是合法 URL"),
    ("   ", "不是合法 URL"),
    ("http://gw.example.com", "须为 HTTPS"),
    ("https://gw.example.com/?q=1", "不得含 query"),
    ("https://gw.example.com/#f", "不得含 query"),
    ("https://u:p@gw.example.com", "不得含 user-info"),
    ("https://:@gw.example.com", "不得含 user-info"),
    ("https://gw.example.com:abc/", "不是合法 URL"),
    ("https://@", "不是合法 URL"),
    ("https://@/gateway", "不是合法 URL"),
])
def test_validate_gateway_url_negative(url, expect):
    with pytest.raises(ConfigurationError, match=expect):
        validate_gateway_url(url, "serverRoot")


# 空 host（scheme/query/userinfo 判定之后 hostname 为空）：原串含 @ 只报类别，不含 @ 照旧回显
@pytest.mark.parametrize("url,expect", [
    ("https://@", "serverRoot 不是合法 URL"),
    ("HTTPS://@", "serverRoot 不是合法 URL"),
    ("https://@/gateway", "serverRoot 不是合法 URL"),
    (" https://@ ", "serverRoot 不是合法 URL"),
    ("https://", "serverRoot 不是合法 URL: https://"),
    ("https:///gateway", "serverRoot 不是合法 URL: https:///gateway"),
    ("https://[::1/gateway", "serverRoot 不是合法 URL: https://[::1/gateway"),
])
def test_validate_gateway_url_empty_host(url, expect):
    with pytest.raises(ConfigurationError) as exc:
        validate_gateway_url(url, "serverRoot")
    assert str(exc.value) == expect


# authority 含反斜杠：解析器不拦，一律拒绝；原串含 @ 不回显，不含 @ 回显原串
@pytest.mark.parametrize("url,expect", [
    (
        "https://host\\evil.example.com/gateway",
        "serverRoot 不是合法 URL: https://host\\evil.example.com/gateway",
    ),
    (
        "https://host\\gateway\\..\\..\\evil",
        "serverRoot 不是合法 URL: https://host\\gateway\\..\\..\\evil",
    ),
    ("https://@host\\evil.example.com/gateway", "serverRoot 不是合法 URL"),
    ("https://host\\evil.example.com/path@x", "serverRoot 不是合法 URL"),
])
def test_validate_gateway_url_backslash_authority(url, expect):
    with pytest.raises(ConfigurationError) as exc:
        validate_gateway_url(url, "serverRoot")
    assert str(exc.value) == expect

def test_validate_gateway_url_normalizes():
    assert validate_gateway_url("https://GW.Example.com:8443/gateway/", "x") == \
        "https://gw.example.com:8443/gateway"
    assert validate_gateway_url("https://@GW.Example.com/gateway", "x") == \
        "https://gw.example.com/gateway"


@pytest.mark.parametrize("url,expect", [
    ("https://user:pw@gw.example.com:8443/gateway", "serverRoot 不得含 user-info: gw.example.com"),
    ("https://user:pw@gw.example.com:abc/gateway", "serverRoot 不得含 user-info: gw.example.com"),
    ("https://user:pw@[::1]:8443/", "serverRoot 不得含 user-info: ::1"),
    ("https://:@gw.example.com", "serverRoot 不得含 user-info: gw.example.com"),
    ("https://user:pw@", "serverRoot 不得含 user-info"),
    ("https://user:pw@/path", "serverRoot 不得含 user-info"),
    ("https://:@", "serverRoot 不得含 user-info"),
    ("https://u:p@", "serverRoot 不得含 user-info"),
])
def test_gateway_user_info_message_reports_host_only(url, expect):
    with pytest.raises(ConfigurationError) as exc:
        validate_gateway_url(url, "serverRoot")
    message = str(exc.value)
    assert message == expect
    assert "user:pw" not in message


@pytest.mark.parametrize("url,expect", [
    ("http://user:pw@gw.example.com", "serverRoot 须为 HTTPS 绝对 URL: http://gw.example.com"),
    ("https://user:pw@gw.example.com?x=1", "serverRoot 不得含 query 或 fragment: https://gw.example.com?x=1"),
    ("https://user:pw@gw.example.com/path?x=1#f", "serverRoot 不得含 query 或 fragment: https://gw.example.com/path?x=1#f"),
    ("https://user:pw@gw.example.com/p;a=b#f", "serverRoot 不得含 query 或 fragment: https://gw.example.com/p;a=b#f"),
    ("https://@gw.example.com:abc/", "serverRoot 不是合法 URL: https://gw.example.com:abc/"),
    ("https://user:pw@[::1", "serverRoot 不是合法 URL"),
    ("https://@[::1", "serverRoot 不是合法 URL"),
    ("https:///user:pw@gw.example.com", "serverRoot 不是合法 URL"),
])
def test_gateway_reject_message_strips_credentials(url, expect):
    with pytest.raises(ConfigurationError) as exc:
        validate_gateway_url(url, "serverRoot")
    message = str(exc.value)
    assert message == expect
    assert "user:pw" not in message
    assert "user@" not in message


@pytest.mark.parametrize("url,category", MALFORMED_CREDENTIAL_URLS)
def test_gateway_malformed_credentials_report_category_only(url, category):
    """解析不出 host 的带凭据畸形地址：@ 两侧是否凭据无从判定，只报类别。"""
    with pytest.raises(ConfigurationError) as exc:
        validate_gateway_url(url, "serverRoot")
    message = str(exc.value)
    assert message == f"serverRoot {category}"
    assert "user:pw" not in message


@pytest.mark.parametrize("url,expect", [
    ("gw.example.com/gateway", "serverRoot 须为 HTTPS 绝对 URL: gw.example.com/gateway"),
    ("foo://", "serverRoot 须为 HTTPS 绝对 URL: foo://"),
    ("http://@", "serverRoot 须为 HTTPS 绝对 URL"),
    ("https:///gateway", "serverRoot 不是合法 URL: https:///gateway"),
    ("https://[::1/gateway", "serverRoot 不是合法 URL: https://[::1/gateway"),
])
def test_gateway_hostless_without_at_matches_pre64_main(url, expect):
    """原串不含 @ 的解析失败：照旧回显原地址。"""
    with pytest.raises(ConfigurationError) as exc:
        validate_gateway_url(url, "serverRoot")
    assert str(exc.value) == expect


def test_gateway_at_in_path_echoes_as_before():
    """@ 在路径而非 authority、host 可识别：照旧回显原地址（与 main 一致）。"""
    with pytest.raises(ConfigurationError) as exc:
        validate_gateway_url("http://gw.example.com/user:pw@x", "serverRoot")
    assert str(exc.value) == "serverRoot 须为 HTTPS 绝对 URL: http://gw.example.com/user:pw@x"


@pytest.mark.parametrize("path", [None, "", "gateway/x", "//x", "/a?b", "/a#b", "https://x.com/p"])
def test_validate_api_path_negative(path):
    with pytest.raises(ConfigurationError):
        validate_api_path(path)


# ---------------- loader：位置与发现 ----------------

def test_load_explicit_path_and_pkg(vec_keys, tmp_path):
    p = tmp_path / "cfg.json"
    _write_config(p, _valid_config_dict(vec_keys))
    assert load(Path(p)).app_key == "app_10012481831"
    assert load(str(p)).app_key == "app_10012481831"
    # 打包默认配置是占位模板，读取成功但必填校验拦截——pkg: 前缀路径至此闭合
    with pytest.raises(ConfigurationError, match="密钥解析失败"):
        load("pkg:wopSdkConfig.json")


def test_load_pkg_missing_resource():
    with pytest.raises(ConfigurationError, match="打包资源不存在"):
        load("pkg:no-such.json")


def test_load_unreadable_path(tmp_path):
    with pytest.raises(ConfigurationError, match="不可读"):
        load(tmp_path / "missing.json")


def test_load_read_oserror(vec_keys, tmp_path, monkeypatch):
    p = tmp_path / "cfg.json"
    _write_config(p, _valid_config_dict(vec_keys))

    def boom(*a, **kw):
        raise OSError("disk")

    monkeypatch.setattr(Path, "read_text", boom)
    with pytest.raises(ConfigurationError, match="读取失败"):
        load(p)


def test_discover_env_explicit_missing(vec_keys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(CONFIG_FILE_ENV, str(tmp_path / "nope.json"))
    with pytest.raises(ConfigurationError, match="显式配置文件不可读"):
        load_default()


def test_discover_env_explicit_hit(vec_keys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    p = tmp_path / "cfg.json"
    _write_config(p, _valid_config_dict(vec_keys))
    monkeypatch.setenv(CONFIG_FILE_ENV, str(p))
    assert load_default().app_key == "app_10012481831"


def test_discover_cwd_candidate(vec_keys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _write_config(tmp_path / "wopSdkConfig.json", _valid_config_dict(vec_keys))
    assert load_default().app_key == "app_10012481831"


def test_discover_all_missing(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(CONFIG_FILE_ENV, raising=False)
    monkeypatch.setattr(loader_mod.resources, "files", lambda pkg: _BoomPkg())
    with pytest.raises(ConfigurationError, match="未找到可读配置文件"):
        load_default()


class _BoomPkg:
    def joinpath(self, name):
        raise FileNotFoundError(name)


# ---------------- transport 发现 ----------------

def test_transport_discovery_no_available(monkeypatch):
    monkeypatch.setattr(discovery_mod, "_available_transports", lambda: {})
    with pytest.raises(ConfigurationError, match="未找到可用 HTTP 传输"):
        discovery_mod.discover_transport()


def test_transport_discovery_env_no_match(monkeypatch):
    monkeypatch.setattr(discovery_mod, "_available_transports", lambda: {"urllib": object})
    monkeypatch.setattr(discovery_mod, "_TRANSPORT_ENV", "WOP_TRANSPORT")
    monkeypatch.setenv("WOP_TRANSPORT", "nope")
    with pytest.raises(ConfigurationError, match="无匹配传输"):
        discovery_mod.discover_transport()


def test_transport_discovery_multiple_without_env(monkeypatch):
    monkeypatch.setattr(discovery_mod, "_available_transports", lambda: {"httpx": object, "requests": object})
    monkeypatch.delenv("WOP_TRANSPORT", raising=False)
    with pytest.raises(ConfigurationError, match="多个 HTTP 传输"):
        discovery_mod.discover_transport()


def test_transport_discovery_single_non_urllib(monkeypatch):
    sentinel = object()
    monkeypatch.setattr(discovery_mod, "_available_transports", lambda: {"httpx": lambda: sentinel})
    monkeypatch.delenv("WOP_TRANSPORT", raising=False)
    assert discovery_mod.discover_transport() is sentinel


def test_transport_discovery_env_match(monkeypatch):
    sentinel = object()
    monkeypatch.setattr(discovery_mod, "_available_transports", lambda: {"httpx": lambda: sentinel})
    monkeypatch.setattr(discovery_mod, "_TRANSPORT_ENV", "WOP_TRANSPORT")
    monkeypatch.setenv("WOP_TRANSPORT", " HTTPX ")
    assert discovery_mod.discover_transport() is sentinel


def _rewired_config(vec_keys):
    return (
        WopSdkConfigBuilder()
        .app_key("app_001")
        .suite("WOP-RSA3072-SHA256")
        .merchant_private_key(vec_keys["rsa3072"]["privatePkcs8B64"])
        .platform_public_key(vec_keys["rsa3072"]["publicSpkiB64"])
        .server_root("https://gw.example.com/gateway")
        .http_client(_http_settings(7_000, 9_000))
        .build()
    )


def test_from_config_rewires_urllib_transport_timeout(monkeypatch, vec_keys):
    """urllib 分发支：适配器按 httpClient 读超时接线（无 peer 依赖，release 环境照跑）。"""
    from wop_sdk.client import WopClient
    from wop_sdk.transports import UrllibTransport

    monkeypatch.setattr(discovery_mod, "_TRANSPORT_ENV", "WOP_TRANSPORT")
    monkeypatch.setattr(discovery_mod, "_available_transports", lambda: {"urllib": UrllibTransport})
    monkeypatch.delenv("WOP_TRANSPORT", raising=False)
    client = WopClient.from_config(_rewired_config(vec_keys))
    assert isinstance(client._transport, UrllibTransport)
    assert client._transport._timeout_s == 9.0


def test_from_config_rewires_httpx_transport_timeouts(monkeypatch, vec_keys):
    """httpx 分发支：connect 跟连接超时，写/池显式跟随读超时。"""
    pytest.importorskip("httpx", reason="httpx 分发支需真实 httpx")
    from wop_sdk.client import WopClient
    from wop_sdk.transports.httpx_transport import HttpxTransport

    monkeypatch.setattr(discovery_mod, "_TRANSPORT_ENV", "WOP_TRANSPORT")
    monkeypatch.setattr(discovery_mod, "_available_transports", lambda: {"httpx": HttpxTransport})
    monkeypatch.setenv("WOP_TRANSPORT", "httpx")
    client = WopClient.from_config(_rewired_config(vec_keys))
    assert isinstance(client._transport, HttpxTransport)
    assert client._transport._client.timeout.connect == 7.0
    assert client._transport._client.timeout.write == 9.0  # 写/池超时显式跟随读超时


def test_from_config_rewires_requests_transport_timeouts(monkeypatch, vec_keys):
    """requests 分发支：timeout 二元组 (connect, read)。"""
    pytest.importorskip("requests", reason="requests 分发支需真实 requests（release 环境仅装 httpx extra）")
    from wop_sdk.client import WopClient
    from wop_sdk.transports.requests_transport import RequestsTransport

    monkeypatch.setattr(discovery_mod, "_TRANSPORT_ENV", "WOP_TRANSPORT")
    monkeypatch.setattr(discovery_mod, "_available_transports", lambda: {"requests": RequestsTransport})
    monkeypatch.setenv("WOP_TRANSPORT", "requests")
    client = WopClient.from_config(_rewired_config(vec_keys))
    assert isinstance(client._transport, RequestsTransport)
    assert client._transport._timeout == (7.0, 9.0)


def _http_settings(connect, read):
    from wop_sdk.config._models import HttpClientSettings

    return HttpClientSettings(connect_timeout=connect, read_timeout=read, max_retry_count=1)


# ---------------- 第三轮残口：行 116/150-152/190 与 SM2/builder 负 timeout ----------------

def test_parse_http_client_unknown_key_ignored(vec_keys):
    parse_config_json(_mutate(vec_keys, httpClient={"foo": 1}))


def test_parse_expired_seconds_integral_float(vec_keys):
    cfg = parse_config_json(_mutate(vec_keys, expiredSeconds=1800.0))
    assert cfg.expired_seconds == 1800


def test_parse_app_key_null_rejected(vec_keys):
    with pytest.raises(ConfigurationError, match="appKey"):
        parse_config_json(_mutate(vec_keys, appKey=None))


def test_validator_sm2_suite(vec_keys):
    d = _valid_config_dict(vec_keys)
    d["suite"] = "WOP-SM2-SM3"
    d["merchantPrivateKey"] = vec_keys["sm2"]["privateDB64"]
    d["platformPublicKey"] = vec_keys["sm2"]["publicPointB64"]
    cfg = parse_config_json(json.dumps(d, ensure_ascii=False))
    assert str(cfg.suite).endswith("WOP-SM2-SM3") or getattr(cfg.suite, "suite_id", cfg.suite) == "WOP-SM2-SM3"


def test_validator_builder_negative_http_timeout(vec_keys):
    from wop_sdk.config._models import HttpClientSettings

    cfg = parse_config_json(json.dumps(_valid_config_dict(vec_keys)))
    bad_http = HttpClientSettings(connect_timeout=-1, read_timeout=30, max_retry_count=0)
    with pytest.raises(ConfigurationError, match="httpClient"):
        (
            WopSdkConfigBuilder()
            .app_key(cfg.app_key)
            .suite(cfg.suite)
            .merchant_private_key(cfg.merchant_private_key)
            .platform_public_key(cfg.platform_public_key)
            .server_root(cfg.server_root)
            .http_client(bad_http)
            .build()
        )


def test_available_transports_reports_installed():
    found = discovery_mod._available_transports()
    assert "urllib" in found
    assert discovery_mod._available_transports.__name__ == "_available_transports"
