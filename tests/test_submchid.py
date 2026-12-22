# -*- coding: utf-8 -*-
"""ISV D-13：子商户身份头 x-wop-sub-mch-id 入签与 AC-20 零回归。"""
import json

import pytest

import wop_sdk.client as client_mod
from wop_sdk.canonical import build_canonical, canonical_headers
from wop_sdk.client import WopClient, WopConfig
from wop_sdk.encoding import b64url_decode
from wop_sdk.config._parser import parse_config_json
from wop_sdk.errors import ConfigurationError
from wop_sdk.keys import load_rsa_public_key
from wop_sdk.signature import verify
from helpers import _valid_config_dict

RSA_REQ = "WOP-RSA3072-SHA256"
PATH = "/gateway/order.create"


@pytest.fixture(scope="module")
def vec_keys(vectors):
    return vectors["keys"]


@pytest.fixture(scope="module")
def rsa_client(vec_keys):
    return WopClient(
        WopConfig(
            app_key="app_10012481831",
            suite=RSA_REQ,
            merchant_private_key=vec_keys["rsa3072"]["privatePkcs8B64"],
            platform_public_key=vec_keys["rsa3072"]["publicSpkiB64"],
        ),
        csprng=lambda n: b"\x5a" * n,
    )


def _assert_signature_valid(client, draft, pub_b64):
    suite_part, rest = draft.headers["x-wop-sign"].split(" ", 1)
    version, expired, names, sig = rest.split("/")
    assert suite_part == RSA_REQ
    signed_map = {n: draft.headers[n] for n in names.split(";")}
    canonical = build_canonical(
        f"{version}/{expired}", draft.method, draft.path, "", canonical_headers(signed_map)
    )
    verify(
        client.suite,
        load_rsa_public_key(pub_b64),
        canonical.encode("utf-8"),
        b64url_decode(sig),
    )


class TestSubMchIdSigned:
    def test_signed_and_signature_valid(self, rsa_client, vec_keys):
        cases = [
            (b'{"k":1}', "L0", ["x-wop-appkey", "x-wop-content-digest", "x-wop-nonce",
                                "x-wop-sub-mch-id", "x-wop-timestamp"]),
            (None, "L0", ["x-wop-appkey", "x-wop-nonce", "x-wop-sub-mch-id",
                          "x-wop-timestamp"]),
            (b'{"amount":1}', "L2", ["x-wop-appkey", "x-wop-content-digest", "x-wop-encrypt",
                                     "x-wop-nonce", "x-wop-sub-mch-id", "x-wop-timestamp"]),
        ]
        for body, level, want in cases:
            draft = rsa_client.build_request(
                "POST", PATH, body, level=level, timestamp_ms=1774340000000, nonce="n",
                request_id="req-001", sub_mch_id="PLF-SUB-001",
            )
            assert draft.headers["x-wop-sub-mch-id"] == "PLF-SUB-001"
            signed_names = draft.headers["x-wop-sign"].split(" ", 1)[1].split("/")[2].split(";")
            assert signed_names == want
            assert "x-wop-request-id" not in signed_names
            _assert_signature_valid(rsa_client, draft, vec_keys["rsa3072"]["publicSpkiB64"])

    def test_trimmed_upstream(self, rsa_client):
        draft = rsa_client.build_request("GET", PATH, sub_mch_id="  PLF-SUB-001  ")
        assert draft.headers["x-wop-sub-mch-id"] == "PLF-SUB-001"

    def test_extra_headers_equivalent_and_signed(self, rsa_client):
        draft = rsa_client.build_request(
            "GET", PATH, extra_headers={"X-Wop-Sub-Mch-Id": " PLF-SUB-001 "}
        )
        assert draft.headers["x-wop-sub-mch-id"] == "PLF-SUB-001"
        signed_names = draft.headers["x-wop-sign"].split(" ", 1)[1].split("/")[2].split(";")
        assert "x-wop-sub-mch-id" in signed_names

    def test_both_sources_rejected(self, rsa_client):
        with pytest.raises(ConfigurationError, match="x-wop-sub-mch-id"):
            rsa_client.build_request(
                "GET", PATH, sub_mch_id="p1",
                extra_headers={"x-wop-sub-mch-id": "p2"},
            )


class TestSubMchIdZeroRegression:  # spec:AC-20
    def test_absent_or_blank_behaves_as_before(self, rsa_client, monkeypatch):
        monkeypatch.setattr(client_mod, "request_id_generator", lambda: "fixed" + "0" * 27)
        common = dict(timestamp_ms=1774340000000, nonce="n1")
        baseline = rsa_client.build_request("POST", PATH, b'{"k":1}', **common)
        for blank in (None, "", "   "):
            draft = rsa_client.build_request("POST", PATH, b'{"k":1}', sub_mch_id=blank, **common)
            assert "x-wop-sub-mch-id" not in draft.headers
            assert draft.headers == baseline.headers


class TestSubMchIdValidation:
    @pytest.mark.parametrize(
        "bad", ["a\nb", "a\rb", "a\x00b", "a\tb", "\tsub", "sub\t", "a\x7fb"]
    )
    def test_control_chars_rejected_pre_trim(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="可打印 ASCII"):
            rsa_client.build_request("GET", PATH, sub_mch_id=bad)

    def test_non_ascii_rejected_without_echo(self, rsa_client):
        with pytest.raises(ConfigurationError, match="可打印 ASCII") as exc:
            rsa_client.build_request("GET", PATH, sub_mch_id="PLF中文")
        assert "中文" not in str(exc.value)

    @pytest.mark.parametrize("bad", ["PLF SUB", "PLF  SUB"])
    def test_internal_space_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="内部空白"):
            rsa_client.build_request("GET", PATH, sub_mch_id=bad)

    def test_length_boundary(self, rsa_client):
        ok = rsa_client.build_request("GET", PATH, sub_mch_id="x" * 128)
        assert ok.headers["x-wop-sub-mch-id"] == "x" * 128
        with pytest.raises(ConfigurationError, match="实际 129"):
            rsa_client.build_request("GET", PATH, sub_mch_id="x" * 129)

    def test_printable_ascii_boundary(self, rsa_client):
        draft = rsa_client.build_request("GET", PATH, sub_mch_id="!~")
        assert draft.headers["x-wop-sub-mch-id"] == "!~"


class TestSubMchIdSources:
    """附录 J/J2 + J3：来源消歧与非 str 输入不得被 str() 归一。"""

    def test_blank_param_with_real_header_uses_header(self, rsa_client):
        draft = rsa_client.build_request(
            "GET", PATH, sub_mch_id="   ",
            extra_headers={"x-wop-sub-mch-id": "PLF-1"},
        )
        assert draft.headers["x-wop-sub-mch-id"] == "PLF-1"

    def test_extra_headers_none_means_unset(self, rsa_client):
        draft = rsa_client.build_request("GET", PATH, extra_headers={"x-wop-sub-mch-id": None})
        assert "x-wop-sub-mch-id" not in draft.headers

    @pytest.mark.parametrize("bad", [123, 12.5, b"PLF-1"])
    def test_extra_headers_non_string_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="须为字符串"):
            rsa_client.build_request("GET", PATH, extra_headers={"x-wop-sub-mch-id": bad})

    @pytest.mark.parametrize("bad", [123, b"PLF-1"])
    def test_param_non_string_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="须为字符串"):
            rsa_client.build_request("GET", PATH, sub_mch_id=bad)

    def test_extra_headers_blank_behaves_as_before(self, rsa_client, monkeypatch):
        monkeypatch.setattr(client_mod, "request_id_generator", lambda: "fixed" + "0" * 27)
        common = dict(timestamp_ms=1774340000000, nonce="n1")
        baseline = rsa_client.build_request("POST", PATH, b'{"k":1}', **common)
        draft = rsa_client.build_request(
            "POST", PATH, b'{"k":1}',
            extra_headers={"x-wop-sub-mch-id": "   "}, **common,
        )
        assert "x-wop-sub-mch-id" not in draft.headers
        assert draft.headers == baseline.headers


class TestSubMchIdExecute:
    """附录 J/J3：一站式 execute 与分步 buildRequest 同等生效。"""

    def test_execute_carries_signed_header(self, vec_keys):
        cfg = parse_config_json(json.dumps(_valid_config_dict(vec_keys)))
        client = WopClient.from_config(cfg, csprng=lambda n: b"\x5a" * n)
        seen = {}

        class Stop(Exception):
            pass

        class RecordingTransport:
            def send(self, method, url, headers, body):
                seen["headers"] = dict(headers)
                raise Stop

        client._transport = RecordingTransport()
        with pytest.raises(Stop):
            client.execute("POST", PATH, b'{"k":1}', sub_mch_id="PLF-SUB-001")
        assert seen["headers"]["x-wop-sub-mch-id"] == "PLF-SUB-001"
        signed_names = seen["headers"]["x-wop-sign"].split(" ", 1)[1].split("/")[2].split(";")
        assert "x-wop-sub-mch-id" in signed_names

        for env, ver in [("prod", None), ("gray", None), ("draft", None), (None, 1), (None, 2147483647), (None, None)]:
            seen.clear()
            with pytest.raises(Stop):
                client.execute("POST", PATH, b"{}", api_route=env if env is not None else ver)
            headers = seen["headers"]
            assert headers.get("x-wop-api-env") == env
            assert headers.get("x-wop-api-ver") == (str(ver) if ver else None)
            assert "x-wop-api-" not in headers["x-wop-sign"]


@pytest.mark.parametrize("options,header,value", [
    *[({"api_route": env}, "x-wop-api-env", env) for env in ("prod", "gray", "draft")],
    *[({"api_route": n}, "x-wop-api-ver", str(n)) for n in (1, 2147483647)],
])
def test_unsigned_route(rsa_client, options, header, value):
    fixed = dict(timestamp_ms=1740000000000, nonce="a"*32, request_id="fixed")
    baseline = rsa_client.build_request("POST", PATH, b"{}", **fixed)
    draft = rsa_client.build_request("POST", PATH, b"{}", **fixed, **options)
    assert draft.headers == {**baseline.headers, header: value}
    assert header not in draft.headers["x-wop-sign"]
    assert rsa_client.build_request("POST", PATH, b"{}", **fixed).headers == baseline.headers


@pytest.mark.parametrize("options", [
    {"api_route": ("prod", 1)}, {"api_route": ""}, {"api_route": "GRAY"},
    {"api_route": " draft"}, {"extra_headers": {"X-WOP-API-ENV": "draft"}},
    *[{"api_route": v} for v in (0, -1, 1.5, True, "v8", 2147483648)],
])
def test_invalid_route(rsa_client, options):
    with pytest.raises(ConfigurationError):
        rsa_client.build_request("POST", PATH, **options)
