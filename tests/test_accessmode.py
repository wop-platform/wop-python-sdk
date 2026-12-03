# -*- coding: utf-8 -*-
"""灰度发布访问控制头 x-wop-access-mode / x-wop-api-version 入签与校验。"""
import json

import pytest

import wop_sdk.client as client_mod
from wop_sdk.canonical import build_canonical, canonical_headers
from wop_sdk.client import WopClient, WopConfig
from wop_sdk.config._parser import parse_config_json
from wop_sdk.encoding import b64url_decode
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


def _signed_names(draft):
    return draft.headers["x-wop-sign"].split(" ", 1)[1].split("/")[2].split(";")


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


class TestAccessHeadersSigned:
    def test_signed_and_signature_valid(self, rsa_client, vec_keys):
        cases = [
            (b'{"k":1}', "L0", ["x-wop-access-mode", "x-wop-api-version", "x-wop-appkey",
                                "x-wop-content-digest", "x-wop-nonce", "x-wop-timestamp"]),
            (None, "L0", ["x-wop-access-mode", "x-wop-api-version", "x-wop-appkey",
                          "x-wop-nonce", "x-wop-timestamp"]),
            (b'{"amount":1}', "L2", ["x-wop-access-mode", "x-wop-api-version", "x-wop-appkey",
                                     "x-wop-content-digest", "x-wop-encrypt", "x-wop-nonce",
                                     "x-wop-timestamp"]),
        ]
        for body, level, want in cases:
            draft = rsa_client.build_request(
                "POST", PATH, body, level=level, timestamp_ms=1774340000000, nonce="n",
                request_id="req-001", access_mode="preview", api_version=2,
            )
            assert draft.headers["x-wop-access-mode"] == "preview"
            assert draft.headers["x-wop-api-version"] == "2"
            assert _signed_names(draft) == want
            _assert_signature_valid(rsa_client, draft, vec_keys["rsa3072"]["publicSpkiB64"])

    def test_trimmed_upstream(self, rsa_client):
        draft = rsa_client.build_request(
            "GET", PATH, access_mode="  preview  ", api_version=" 2 "
        )
        assert draft.headers["x-wop-access-mode"] == "preview"
        assert draft.headers["x-wop-api-version"] == "2"

    def test_version_normalized_to_decimal(self, rsa_client):
        draft = rsa_client.build_request("GET", PATH, api_version="002")
        assert draft.headers["x-wop-api-version"] == "2"

    def test_only_mode_public(self, rsa_client):
        draft = rsa_client.build_request("GET", PATH, access_mode="public")
        assert draft.headers["x-wop-access-mode"] == "public"
        assert "x-wop-api-version" not in draft.headers
        assert "x-wop-access-mode" in _signed_names(draft)

    def test_only_version_explicit_public(self, rsa_client):
        draft = rsa_client.build_request("GET", PATH, api_version=3)
        assert draft.headers["x-wop-api-version"] == "3"
        assert "x-wop-access-mode" not in draft.headers
        assert "x-wop-api-version" in _signed_names(draft)


class TestAccessHeadersZeroRegression:
    def test_absent_or_blank_behaves_as_before(self, rsa_client, monkeypatch):
        monkeypatch.setattr(client_mod, "request_id_generator", lambda: "fixed" + "0" * 27)
        common = dict(timestamp_ms=1774340000000, nonce="n1")
        baseline = rsa_client.build_request("POST", PATH, b'{"k":1}', **common)
        variants = [
            {},
            {"access_mode": None, "api_version": None},
            {"access_mode": "", "api_version": ""},
            {"access_mode": "   "},
            {"extra_headers": {"x-wop-access-mode": "   ", "x-wop-api-version": "  "}},
            {"extra_headers": {"x-wop-access-mode": None, "x-wop-api-version": None}},
        ]
        for variant in variants:
            draft = rsa_client.build_request("POST", PATH, b'{"k":1}', **common, **variant)
            assert "x-wop-access-mode" not in draft.headers
            assert "x-wop-api-version" not in draft.headers
            assert draft.headers == baseline.headers


class TestPreviewRequiresVersion:
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"access_mode": "preview"},
            {"extra_headers": {"x-wop-access-mode": "preview"}},
            {"access_mode": "preview", "api_version": ""},
            {"access_mode": "preview", "api_version": "   "},
            {"access_mode": "preview", "extra_headers": {"x-wop-api-version": "  "}},
            {"extra_headers": {"x-wop-access-mode": " preview ", "x-wop-api-version": ""}},
        ],
    )
    def test_preview_without_version_rejected(self, rsa_client, kwargs):
        with pytest.raises(ConfigurationError, match="preview.*api_version"):
            rsa_client.build_request("GET", PATH, **kwargs)

    def test_preview_with_version_accepted(self, rsa_client):
        draft = rsa_client.build_request(
            "GET", PATH, access_mode="preview", api_version=1
        )
        assert draft.headers["x-wop-access-mode"] == "preview"
        assert draft.headers["x-wop-api-version"] == "1"

    def test_public_without_version_accepted(self, rsa_client):
        draft = rsa_client.build_request("GET", PATH, access_mode="public")
        assert draft.headers["x-wop-access-mode"] == "public"


class TestAccessModeValidation:
    @pytest.mark.parametrize(
        "bad", ["PREVIEW", "Preview", "PUBLIC", "previ ew", "preview2", "public!", "pre\x00view"]
    )
    def test_invalid_mode_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="public/preview"):
            rsa_client.build_request("GET", PATH, access_mode=bad)

    @pytest.mark.parametrize("bad", [123, True, b"preview", ["preview"]])
    def test_non_string_mode_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="须为字符串"):
            rsa_client.build_request("GET", PATH, access_mode=bad)


class TestApiVersionValidation:
    @pytest.mark.parametrize(
        "bad", [0, -1, True, False, 1.5, "abc", "1.5", "+1", "-1", "0", "\uff11"]
    )
    def test_invalid_version_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="正整数"):
            rsa_client.build_request("GET", PATH, api_version=bad)

    def test_positive_int_and_decimal_string_accepted(self, rsa_client):
        for value, expected in [(1, "1"), ("2", "2"), (" 3 ", "3"), ("0004", "4")]:
            draft = rsa_client.build_request("GET", PATH, api_version=value)
            assert draft.headers["x-wop-api-version"] == expected

    @pytest.mark.parametrize("bad", [1.5, b"2", ["2"]])
    def test_non_integer_non_string_version_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="正整数"):
            rsa_client.build_request("GET", PATH, api_version=bad)


class TestAccessHeaderSources:
    def test_blank_param_with_real_header_uses_header(self, rsa_client):
        draft = rsa_client.build_request(
            "GET", PATH, access_mode="   ", api_version="",
            extra_headers={"x-wop-access-mode": "preview", "x-wop-api-version": "2"},
        )
        assert draft.headers["x-wop-access-mode"] == "preview"
        assert draft.headers["x-wop-api-version"] == "2"

    def test_extra_headers_signed_and_normalized(self, rsa_client):
        draft = rsa_client.build_request(
            "GET", PATH,
            extra_headers={"X-Wop-Access-Mode": " preview ", "X-Wop-Api-Version": " 2 "},
        )
        assert draft.headers["x-wop-access-mode"] == "preview"
        assert draft.headers["x-wop-api-version"] == "2"
        assert _signed_names(draft) == [
            "x-wop-access-mode", "x-wop-api-version", "x-wop-appkey",
            "x-wop-nonce", "x-wop-timestamp",
        ]

    @pytest.mark.parametrize("bad", [123, True, b"public"])
    def test_extra_headers_non_string_mode_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="须为字符串"):
            rsa_client.build_request(
                "GET", PATH, extra_headers={"x-wop-access-mode": bad}
            )

    @pytest.mark.parametrize("bad", [2, 2.5, b"2", True])
    def test_extra_headers_non_string_version_rejected(self, rsa_client, bad):
        with pytest.raises(ConfigurationError, match="须为字符串"):
            rsa_client.build_request(
                "GET", PATH, extra_headers={"x-wop-api-version": bad}
            )

    def test_both_sources_mode_rejected(self, rsa_client):
        with pytest.raises(ConfigurationError, match="x-wop-access-mode"):
            rsa_client.build_request(
                "GET", PATH, access_mode="public",
                extra_headers={"X-Wop-Access-Mode": "public"},
            )

    def test_both_sources_version_rejected(self, rsa_client):
        with pytest.raises(ConfigurationError, match="x-wop-api-version"):
            rsa_client.build_request(
                "GET", PATH, api_version=2,
                extra_headers={"X-Wop-Api-Version": "2"},
            )

    def test_blank_param_does_not_conflict_with_header(self, rsa_client):
        draft = rsa_client.build_request(
            "GET", PATH, access_mode="  ", api_version="",
            extra_headers={"x-wop-access-mode": "public", "x-wop-api-version": "5"},
        )
        assert draft.headers["x-wop-access-mode"] == "public"
        assert draft.headers["x-wop-api-version"] == "5"


class TestAccessHeadersExecute:
    def test_execute_carries_signed_headers(self, vec_keys):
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
            client.execute(
                "POST", PATH, b'{"k":1}', access_mode="preview", api_version=2
            )
        assert seen["headers"]["x-wop-access-mode"] == "preview"
        assert seen["headers"]["x-wop-api-version"] == "2"
        signed_names = seen["headers"]["x-wop-sign"].split(" ", 1)[1].split("/")[2].split(";")
        assert "x-wop-access-mode" in signed_names
        assert "x-wop-api-version" in signed_names
