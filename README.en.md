# WOP Python SDK

[![PyPI](https://img.shields.io/pypi/v/wop-python-sdk)](https://pypi.org/project/wop-python-sdk/) [![Python 3.9+](https://img.shields.io/pypi/pyversions/wop-python-sdk)](https://pypi.org/project/wop-python-sdk/) [![Release](https://img.shields.io/github/v/release/wop-platform/wop-python-sdk)](https://github.com/wop-platform/wop-python-sdk/releases)
[![Coverage](https://img.shields.io/badge/coverage-99.78%25-brightgreen)](https://github.com/wop-platform/wop-python-sdk/actions/workflows/ci.yml) [![Gherkin](https://img.shields.io/badge/bdd-21%20scenarios-orange)](tests/features/wop_merchant.feature) ![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/wop-platform/wop-python-sdk?utm_source=oss&utm_medium=github&utm_campaign=wop-platform%2Fwop-python-sdk&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)


The official merchant-side Python client library for the WOP gateway. It encapsulates
the protocol core (suite parsing / structured signing / content digest / L2 digital
envelope / verify-and-decrypt) plus a pluggable HTTP adapter layer, so merchants can
integrate securely without understanding canonicalRequest, suite derivation or the
wire byte formats.

- Python ≥ 3.9
- All four suites supported: `WOP-RSA2048-SHA256` / `WOP-RSA3072-SHA256` / `WOP-RSA4096-SHA256` / `WOP-SM2-SM3`
- Crypto dependencies (the single designated path): `cryptography` (RSA/AES) +
  `gmssl ≥ 3.2.2` (SM2/SM3/SM4)
- Zero extra runtime dependencies in the core; HTTP adapters ship as peer
  dependencies (`wop-python-sdk[httpx]` / `wop-python-sdk[requests]`)

## Quick Start

```bash
pip install wop-python-sdk            # or from source: pip install -e .
pip install 'wop-python-sdk[httpx]'   # optional: httpx peer adapter (requests extras also available)
```

```python
from wop_sdk import WopClient, WopConfig
from wop_sdk.transports import UrllibTransport, send_draft

client = WopClient(WopConfig(
    app_key="app_10012481831",
    suite="WOP-RSA2048-SHA256",            # or WOP-RSA4096-SHA256 / WOP-SM2-SM3
    merchant_private_key=MERCHANT_PRIV_PEM,  # merchant private key (PEM or single-line Base64)
    platform_public_key=PLATFORM_PUB_PEM,    # platform public key (PEM or single-line Base64)
    gateway_base_url="https://wop.example.com",
))

# L0 plaintext request
draft = client.build_request("POST", "/gateway/order.create", {"orderId": 42})

# Send with any HTTP stack; here the stdlib urllib adapter
resp = send_draft(UrllibTransport(), client._config.gateway_base_url, draft)

# Verify the platform response (fixed F6 order: verify signature → digest recheck →
# DEK unwrap → alg family comparison → bulk decrypt)
result = client.verify_response(resp.headers, resp.body, "/gateway/order.create")
if result.ok:
    print(result.plaintext)
else:
    print(result.reason)  # signature/decrypt failures are blurred (I7); format /
                          # integrity / consistency errors are explicit
```

## Select an API environment or version

Merchants with access to the API can select one route per request.

- Choose `prod`, `gray`, or `draft` with `x-wop-api-env`. Example: `client.execute("POST", path, body, api_route="draft")`.
- Choose a version number from 1 to 2147483647 with `x-wop-api-ver`. Use the API version number, not the database ID. Example: `client.execute("POST", path, body, api_route=8)`.

The SDK adds the selected header after signing. Neither header is signed. Pass one environment name or version number to `api_route`. Omit the route for default routing. The gateway URL and API path stay the same.

## ISV Sub-Merchant Identity (ISV D-13)

When calling business APIs on behalf of a sub-merchant, pass `sub_mch_id` per request
(value = the sub-merchant's `plf_co_id`):

```python
draft = client.build_request("POST", "/gateway/order/create", body, level="L0",
                             sub_mch_id="PLF-SUB-001")
# one-shot:
result = client.execute("POST", "/gateway/order/create", body, level="L0",
                        sub_mch_id="PLF-SUB-001")
```

The SDK writes `x-wop-sub-mch-id` before signing and includes it in the `x-wop-sign`
signedHeaders. Leading/trailing whitespace is trimmed; the value must be printable ASCII
(0x20–0x7E), contain no internal whitespace, and be at most 128 characters — violations
raise `ConfigurationError`. Omitting it (or passing blank) keeps the app's own identity:
the header is absent and the header set/signature are byte-identical to earlier versions
(AC-20). Passing the header via `extra_headers` is equivalent to the parameter; supplying
both is rejected. The header takes effect only when the gateway sub-merchant gray gate is
open for the app and the app is an ISV app (`app_type=20`).

## Per-Request Gateway Override (server_root)

`execute` accepts a `server_root` keyword to retarget a single request (§6.1/K3): when
provided (non-blank after trim), the candidate set for that request is exactly
`[normalized override]` — backup gateways and retries are all disabled, and a failure
propagates as-is (never wrapped in the "all gateways exhausted" message). The override
is validated and normalized with the same rules as load-time `serverRoot` (HTTPS,
query/fragment/non-empty user-info rejected, host lowercased, explicit `:443` and trailing `/` dropped);
invalid values raise `ConfigurationError` at call time. A blank value means "no
override". The signed request is built once and is byte-identical to the non-override
case (the signature covers the path, not the host).

```python
result = client.execute("POST", "/gateway/order/create", body,
                        server_root="https://gw-other.example.com/gateway")
```

## Request Body Input

The `body` argument of `build_request` / `execute` accepts three kinds of input:

- `None`, omitted, empty `bytes`, or empty `str`: no body, so `x-wop-content-digest`
  is absent (D2);
- `bytes` / `str`: sent as UTF-8 bytes verbatim, never wrapped in JSON quotes
  (existing callers' wire bytes stay unchanged);
- dataclass, `dict`, `list`, `tuple`, `Decimal`, `datetime`, `date`: encoded as compact
  UTF-8 JSON and used as the wire body, then entering the existing digest, signing, and
  L2 encryption path.

Encoding rules (`wop-specs` appendix O6):

- `Decimal` keeps its digits and never uses an exponent: `Decimal("1.10")` → `1.10`,
  `Decimal("1E+21")` → `1000000000000000000000`;
- `float` keeps its shortest round-trip form; the SDK does not rewrite it;
- `datetime` → `yyyy-MM-dd HH:mm:ss`; `.SSS` is appended when the sub-second part is
  non-zero (finer digits are truncated). Values with a time zone are converted to UTC+8;
  values without one are printed as is. `date` → `yyyy-MM-dd`;
- SDK numeric bounds: a `Decimal` whose exponent magnitude exceeds 9999 and an `int` with more than
  4300 digits are rejected too (the expanded length is decided by the input);
- `NaN`, `±Inf`, circular references, and types not listed above have no faithful JSON
  form and are rejected as unencodable input.

Plain class instances, `set`, circular references, and other unencodable inputs raise
`ConfigurationError` before signing and before any network IO. An empty body combined
with `level="L2"` is rejected at construction (L2 never encrypts empty plaintext). The
response direction (`verify_response` / `verify_callback`) still accepts raw `bytes` /
`str` only.

## Key Preparation

Keys are passed as strings (PEM or single-line Base64) and parsed inside the SDK
(D12 distribution contract):

| Suite | Merchant private key | Platform public key | Constraint |
|-------|----------------------|---------------------|------------|
| `WOP-RSA2048-SHA256` | PKCS#8 DER, Base64/PEM | X.509 SPKI DER, Base64/PEM | must be 2048-bit |
| `WOP-RSA3072-SHA256` | PKCS#8 DER, Base64/PEM | X.509 SPKI DER, Base64/PEM | must be 3072-bit |
| `WOP-RSA4096-SHA256` | same | same | must be 4096-bit |
| `WOP-SM2-SM3` | scalar `d`, 32 bytes, Base64 | uncompressed point `04‖X‖Y`, 65 bytes, Base64 | the point must lie on sm2p256v1 (I5) |

- RSA keys accept both PEM wrappers (`-----BEGIN PUBLIC KEY-----`) and bare Base64;
- SM2 material fed to an RSA suite (or vice versa) is rejected at configuration time;
  cross-family suite combinations (e.g. `WOP-RSA3072-SM3`) are rejected at parse time.

## L0 / L2 Examples

### L0 (plaintext; the digest is the only integrity line of defense)

```python
draft = client.build_request("POST", "/gateway/order.query", {"orderId": 42})
# With a body, x-wop-content-digest is always produced and always enters
# signedHeaders (D2/I1); with no body (GET) the header is absent.
```

### L2 (digital envelope: full-body AES-256-GCM / SM4-GCM encryption)

```python
draft = client.build_request("POST", "/gateway/order.create", {"card": "6222..."}, level="L2")
# wire_body = {"encrypted":"<base64url(ciphertext||tag)>"}
# x-wop-encrypt: L2;dek=<base64url(OAEP/SM2-wrapped DEK payload)>
# DEK and IV are freshly generated via CSPRNG on every call (I4: an IV is never
# reused under the same key).

result = client.verify_response(resp.headers, resp.body, "/gateway/order.create")
# result.plaintext = the decrypted business payload

# Callback verification (URI is the callback path; method is always POST)
cb = client.verify_callback(cb_headers, cb_body, "/callback/notify")
```

Wire formats (F7/D9/D10): everything is base64url **without padding** (`=` strictly
rejected); RSA signatures are PKCS#1 v1.5; SM2 signatures are raw `r‖s` 64 bytes
(DER forbidden); SM2 ciphertext is bare `C1C3C2` (C1 = uncompressed point, 65B);
RSA-OAEP uses explicit double SHA-256 with an empty label.

## Vector Self-Test

The golden vector fixture lives at `tests/fixtures/crypto-vectors.json` (byte-identical
to the gateway source of truth; do not edit). Re-run the conformance suite locally:

```bash
pip install -e '.[httpx]' coverage
python3 -m pytest --cov=wop_sdk --cov-branch --cov-fail-under=98
```

Covered: byte-exact RSA2048/3072/4096 and SM2 signatures, OAEP wrap/unwrap, byte-exact
AES-256-GCM and SM4-GCM ciphertexts, SM3/SHA-256 digests, DEK payload assembly, and
every digest-header format rule. Negative vectors include tampering, cross-family
material, 63-byte / 65-byte signatures, base64url with `=`, the legacy C1C2C3
ordering, and the MGF1-SHA1 trap ciphertext — all must be rejected. CI runs the
same command on a 3.9–3.14 matrix.

## Error Handling and Blurring

- **Explicit** (public protocol knowledge, to help integration debugging): suite
  format/cross-family errors, key material errors, digest header format and mismatch,
  DEK alg vs suite family inconsistency;
- **Blurred** (key-dependent decisions, oracle-resistant, I7): "签名验证失败"
  (signature verification failed) and "解密失败" (decryption failed) — external
  messages never distinguish tag failure from wrong key or similar details.
