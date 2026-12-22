# -*- coding: utf-8 -*-
"""WopClient：协议核心编排（spec §2 概念 API 的 Python 映射）。

- build_request：归一 body（bytes/str 原文；dataclass 与其余值类型经 body_json 编码紧凑 UTF-8 JSON）→
  组装协议头 + 签名 + 可选 L2 信封 → RequestDraft（零网络 IO）；
- verify_response / verify_callback：F6 固定顺序（结构前置校验 → 验签 → digest 复核 →
  DEK 解包 → alg 族比对 → bulk 解密），失败统一 VerifyResult(ok=False, reason, error)，
  验签/解密类 reason 模糊（I7），格式/完整性/一致性类 reason 明确（10.2）。
"""
import logging
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass, is_dataclass
from datetime import date, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Callable, ClassVar, Dict, Literal, Optional, Protocol, Union

if TYPE_CHECKING:
    from .config._models import WopSdkConfig
    from .transports import Transport

from . import body_json
from .canonical import build_canonical, canonical_headers
from .digest import build_digest_header, verify_digest_header
from .encoding import b64url_encode
from .envelope import open_l2, seal_l2
from .config._validator import validate_api_path, validate_gateway_url
from .errors import (
    ConfigurationError,
    DecryptError,
    DekConsistencyError,
    DigestMismatchError,
    ProtocolFormatError,
    SignatureVerifyError,
    SuiteParseError,
    UnsupportedSuiteError,
    WopGatewayResponseError,
    WopSdkError,
)
from .keys import (
    load_rsa_private_key,
    load_rsa_public_key,
    load_sm2_private_key,
    load_sm2_public_key,
)
from .signature import sign, verify
from .sm2crypto import PLATFORM_INBOUND_USER_ID, Sm2Ops, sm2_derive_public_hex
from .suites import Suite, parse_suite

Csprng = Callable[[int], bytes]


class _DataclassInstance(Protocol):
    __dataclass_fields__: ClassVar[dict[str, Any]]


BodyInput = Union[bytes, str, dict[Any, Any], list[Any], tuple[Any, ...], _DataclassInstance, Decimal, datetime, date]

_LEVELS = ("L0", "L2")
_DEK_PREFIX = "L2;dek="
_HEADER_REQUEST_ID = "x-wop-request-id"
_HEADER_SUB_MCH_ID = "x-wop-sub-mch-id"

# 附录 I/I3 日志义务：出向构造点 INFO 打印最终透传头值（非敏感，豁免脱敏）
_OUT_LOG = logging.getLogger("wop_sdk.outbound")

# 附录 I/I2 trim 集 = G2 TrimAll 空白类（空格、\t、\n、\x0B、\f、\r）；不用 str.strip()（Unicode 空白超集）
_TRIM_CHARS = " \t\n\x0B\f\r"

# 附录 I/I3：缺省 requestId 生成器（可整体替换——测试确定性锚，与 csprng 注入同级）
request_id_generator: Callable[[], str] = lambda: uuid.uuid4().hex


def resolve_request_id(raw: Optional[str]) -> Optional[str]:
    """附录 I/I2 requestId 校验（构造即拒，configuration 类）。

    1. trim 前按**原值**逐字符扫描控制字符（< 0x20 或 == 0x7F，含 CR/LF/NUL/DEL）——防头注入；
    2. trim（G2 TrimAll 同集）后为空 → 视为未设置（返回 None，走缺省生成）；
    3. trim 后 UTF-8 编码字节 > 128 → 拒（网关 header 缓冲按字节计）。
    返回 trim 后上行值；None = 未设置。
    """
    if raw is None:
        return None
    for ch in raw:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise ConfigurationError(f"requestId 含控制字符（防头注入）: {ord(ch)}")
    trimmed = raw.strip(_TRIM_CHARS)
    if not trimmed:
        return None
    utf8_len = len(trimmed.encode("utf-8"))
    if utf8_len > 128:
        raise ConfigurationError(f"requestId UTF-8 字节长度不能超过 128（实际 {utf8_len}）")
    return trimmed


def resolve_sub_mch_id(raw: Optional[str]) -> Optional[str]:
    """ISV D-13 子商户身份头 x-wop-sub-mch-id 校验（构造即拒，configuration 类）。

    1. trim 前按**原值**逐字符扫描可打印 ASCII（0x20..0x7E）——控制字符（CR/LF/NUL/DEL 等）
       防头注入，非 ASCII 在 HTTP 头编码下不可靠；
    2. trim（G2 TrimAll 同集）后为空 → 视为未设置（返回 None，头缺席 = 应用自身身份，AC-20）；
    3. trim 后含内部空格 → 拒（网关 canonical 的 trimall 会折叠内部空白，而身份查询只做
       trim，内部空白破坏签名与身份一一对应）；
    4. trim 后长度 > 128 字符 → 拒（ASCII 下字符数 = 字节数）。
    返回 trim 后上行值；None = 未设置。
    """
    if raw is None:
        return None
    if not isinstance(raw, str):
        # J2 构造即拒：非 str（如数值型 plf_co_id）不得被 str() 归一后静默入签
        raise ConfigurationError(
            f"subMchId 须为字符串（子商户 plf_co_id），实际 {type(raw).__name__}"
        )
    for ch in raw:
        if ord(ch) < 0x20 or ord(ch) > 0x7E:
            raise ConfigurationError(f"subMchId 须为可打印 ASCII（防头注入/签名歧义）: {ord(ch)}")
    trimmed = raw.strip(_TRIM_CHARS)
    if not trimmed:
        return None
    if " " in trimmed:
        raise ConfigurationError("subMchId 不能包含内部空白")
    if len(trimmed) > 128:
        raise ConfigurationError(f"subMchId 长度不能超过 128（实际 {len(trimmed)}）")
    return trimmed


def _now_ms() -> int:
    """毫秒时间戳（F9）；独立函数便于测试冻结。"""
    return int(time.time() * 1000)


@dataclass(frozen=True)
class WopConfig:
    """商户接入配置（密钥为材料串：PEM 或 Base64 单行，D12）。"""

    app_key: str
    suite: str
    merchant_private_key: str
    platform_public_key: str
    gateway_base_url: Optional[str] = None

    def __repr__(self) -> str:
        # K16：凭证字段打码
        return (
            f"WopConfig(app_key={self.app_key!r}, suite={self.suite!r}, "
            f"merchant_private_key=****, platform_public_key=****, "
            f"gateway_base_url={self.gateway_base_url!r})"
        )


@dataclass
class RequestDraft:
    """出向请求草稿：headers + wireBody，商户可直接交给任意 HTTP 栈。"""

    method: str
    path: str
    headers: Dict[str, str]
    wire_body: Optional[bytes]
    level: str


def _without_host_header(draft: RequestDraft) -> RequestDraft:
    """去掉商户显式设置的 ``Host``（不属签名集合，§7.3）。

    切到备用网关时沿用原 ``Host`` 会让虚拟主机路由把请求送回主网关；
    由传输层按目标地址重新生成才是正确目标。
    """
    if not any(name.lower() == "host" for name in draft.headers):
        return draft
    return RequestDraft(
        draft.method,
        draft.path,
        {k: v for k, v in draft.headers.items() if k.lower() != "host"},
        draft.wire_body,
        draft.level,
    )


@dataclass
class VerifyResult:
    """响应/回调校验结果；reason 对验签/解密类模糊（I7）。

    error 携带原始分类异常（WopSdkError 子类，仅失败时非 None），
    供消费方按 10.2 错误分类编程处理（对齐 Go VerifyResult.Code）。
    """

    ok: bool
    plaintext: Optional[bytes] = None
    reason: Optional[str] = None
    error: Optional[WopSdkError] = None


class WopClient:
    """协议核心客户端 + 一站式 execute 入口（config-spec K17）。"""

    _default_lock = threading.Lock()
    _default_client: Optional["WopClient"] = None

    def __init__(self, config: WopConfig, csprng: Csprng = os.urandom):
        if not config.app_key or not config.app_key.strip():
            raise ConfigurationError("appKey 不能为空")
        self._config = config
        self._suite = parse_suite(config.suite)
        if self._suite.family == "RSA":
            self._signer = load_rsa_private_key(
                config.merchant_private_key, self._suite.key_bits
            )
            self._wrap_pub = load_rsa_public_key(
                config.platform_public_key, self._suite.key_bits
            )
        else:
            d = load_sm2_private_key(config.merchant_private_key)
            merchant_pub_hex = sm2_derive_public_hex(d.hex())
            self._signer = Sm2Ops(
                private_key_hex=d.hex(),
                public_xy_hex=merchant_pub_hex,
                user_id=config.app_key,
            )
            platform_pub = load_sm2_public_key(config.platform_public_key)
            # spec:D15 入向验签 ZA userId = 平台固定值（非商户 appKey；D14 的 appKey 仅限
            # 出向签名者 _signer）。L2 出向加密不走 _sm3_z，user_id 对 seal_l2 无影响。
            self._wrap_pub = Sm2Ops(
                public_xy_hex=platform_pub.xy_hex, user_id=PLATFORM_INBOUND_USER_ID
            )
        self._csprng = csprng
        self._sdk_config: Optional["WopSdkConfig"] = None
        self._transport: Optional["Transport"] = None

    @classmethod
    def default_client(cls) -> "WopClient":
        """惰性：load_default → 传输发现 → 构造；并发首调单实例（K15）。"""
        with cls._default_lock:
            if cls._default_client is None:
                from .config import load_default

                cls._default_client = cls.from_config(load_default())
            return cls._default_client

    @classmethod
    def from_config(cls, sdk_config: "WopSdkConfig", csprng: Csprng = os.urandom) -> "WopClient":
        """显式配置构造（不进默认实例缓存，K11）。"""
        from .transport_discovery import discover_transport
        from .transports import UrllibTransport

        if sdk_config.transport is not None:
            transport = sdk_config.transport
        else:
            transport = discover_transport()
            # 默认发现出的适配器接线 httpClient 超时；显式注入的 transport 不改写。
            from .transports.httpx_transport import HttpxTransport
            from .transports.requests_transport import RequestsTransport

            timeout = sdk_config.http_client
            if isinstance(transport, UrllibTransport):
                transport = UrllibTransport(timeout_ms=timeout.read_timeout)
            elif isinstance(transport, HttpxTransport):
                transport = HttpxTransport(
                    connect_timeout_ms=timeout.connect_timeout,
                    read_timeout_ms=timeout.read_timeout,
                )
            elif isinstance(transport, RequestsTransport):
                transport = RequestsTransport(
                    connect_timeout_ms=timeout.connect_timeout,
                    read_timeout_ms=timeout.read_timeout,
                )
        core = WopConfig(
            app_key=sdk_config.app_key,
            suite=sdk_config.suite,
            merchant_private_key=sdk_config.merchant_private_key,
            platform_public_key=sdk_config.platform_public_key,
            gateway_base_url=sdk_config.server_root,
        )
        client = cls(core, csprng=csprng)
        client._sdk_config = sdk_config
        client._transport = transport
        return client

    @classmethod
    def reset_default(cls) -> None:
        """丢弃默认实例；须先 clear_cache() 再调用（K26）。"""
        with cls._default_lock:
            cls._default_client = None

    @property
    def suite(self) -> Suite:
        return self._suite

    def __repr__(self) -> str:
        return f"WopClient(suite={self._suite.security_req!r}, app_key={self._config.app_key!r})"

    # ---------- 出向 ----------

    def build_request(
        self,
        method: str,
        path: str,
        body: Optional[BodyInput] = None,
        *,
        level: str = "L0",
        query_string: str = "",
        expired_seconds: int = 1800,
        extra_headers: Optional[Dict[str, str]] = None,
        timestamp_ms: Optional[int] = None,
        nonce: Optional[str] = None,
        request_id: Optional[str] = None,
        sub_mch_id: Optional[str] = None,
        api_route: Optional[Union[Literal["prod", "gray", "draft"], int]] = None,
    ) -> RequestDraft:
        """构造请求（F9）：协议头组装 → L2 可选封装 → canonicalRequest → 签名。

        body 输入三类：None/省略/空 bytes/空 str = 无 body（digest 头缺席，D2）；
        bytes/str 按 UTF-8 原文直传（不加 JSON 引号）；dataclass、dict、list、tuple、Decimal、
        datetime、date 经 body_json 编码为紧凑 UTF-8 JSON 后作为 wire body。不可编码或编码
        失败构造即抛 ConfigurationError，发生在签名与网络 IO 之前。
        timestamp_ms / nonce 为确定性钩子（重放/联调用；镜像 Go WithTimestamp/
        WithNonce）。随机流消费顺序合同（wop-specs/interop/v1）：
        [16B nonce 池][CEK][12B IV][k…]——nonce 注入时跳过 nonce 池段。
        request_id 为商户请求标识（附录 I：x-wop-request-id 透传头，恒不入签；
        须为不含个人数据的不透明关联标识）；未传/空白 → 缺省生成 UUID 去连字符
        （头恒存在），显式传值 trim 后原值上行，控制字符（trim 前扫描）与超长
        （trim 后 UTF-8 字节 > 128）构造即拒。extra_headers 携带该头等价
        request_id 参数（同解析链、恒不入签）；双来源同传构造即拒（configuration）。
        sub_mch_id 为 ISV 子商户身份（D-13，值 = 子商户 plf_co_id）：签名前写入
        x-wop-sub-mch-id 并自动纳入 signedHeaders；未传/空白 = 应用自身身份（头缺席，
        与旧版逐字节一致，AC-20）。须为可打印 ASCII、无内部空白、trim 后 ≤128 字符，
        违规构造即拒。extra_headers 携带该头等价 sub_mch_id 参数，双来源同传即拒。
        extra_headers 仅接受应用自定义头；除上述两保留头外，任何 x-wop-* 头
        构造即拒（configuration，spec §2.1 冻结头表：值来源由 SDK 决定）。
        """
        if level not in _LEVELS:
            raise ConfigurationError("level 必须为 L0 或 L2，实际 %r" % level)
        # §2.1 冻结头表：x-wop-* 值来源由 SDK 决定；仅 request-id/sub-mch-id 两保留头
        # 有专用解析链，其余一律构造即拒（先于 CSPRNG/L2 封装，fail-fast）
        for name in (extra_headers or {}):
            low = name.strip().lower()
            if low in ("x-wop-api-env", "x-wop-api-ver"):
                raise ConfigurationError(
                    f"extra_headers 不得携带保留头 {low!r}，请通过 api_route 指定路由"
                )
            if low.startswith("x-wop-") and low not in (
                _HEADER_REQUEST_ID,
                _HEADER_SUB_MCH_ID,
            ):
                raise ConfigurationError(
                    f"extra_headers 不得携带保留头 {low!r}（x-wop-* 由 SDK 构造）"
                )
        # 附录 I/I2：requestId 构造即校验（fail-fast，不延迟到发送前）。
        # extra_headers 的 x-wop-request-id 等价显式参数（同 trim/控制字符/长度链）；
        # 双来源同传 = 歧义，构造即拒（K12 fail-fast 同款）
        if isinstance(api_route, str):
            if api_route not in ("prod", "gray", "draft"):
                raise ConfigurationError("api_route 仅支持 prod、gray、draft")
        elif api_route is not None and (type(api_route) is not int or not 1 <= api_route <= 2147483647):
            raise ConfigurationError("api_route 必须是有效环境或 1 至 2147483647 的整数")
        header_request_id = next(
            (
                str(value)
                for name, value in (extra_headers or {}).items()
                if name.strip().lower() == _HEADER_REQUEST_ID
            ),
            None,
        )
        if header_request_id is not None and request_id is not None:
            raise ConfigurationError(
                "request_id 参数与 extra_headers['x-wop-request-id'] 同时显式提供，请仅保留一处"
            )
        resolved_request_id = resolve_request_id(
            request_id if request_id is not None else header_request_id
        )
        # ISV D-13：subMchId 同解析链（extra_headers 等价参数；双来源同传 = 歧义即拒）
        header_sub_mch_id = next(
            (
                value
                for name, value in (extra_headers or {}).items()
                if name.strip().lower() == _HEADER_SUB_MCH_ID
            ),
            None,
        )
        # 两侧各按 J2 解析（trim 后空 = 未设置）：只有两侧都解析出值才构成双来源歧义
        param_resolved = resolve_sub_mch_id(sub_mch_id)
        header_resolved = resolve_sub_mch_id(header_sub_mch_id)
        if param_resolved is not None and header_resolved is not None:
            raise ConfigurationError(
                "sub_mch_id 参数与 extra_headers['x-wop-sub-mch-id'] 同时显式提供，请仅保留一处"
            )
        resolved_sub_mch_id = (
            param_resolved if param_resolved is not None else header_resolved
        )
        safe_method = method.strip().upper()
        # spec:interop-v1 随机流消费顺序：nonce 池最前，先于 seal_l2 的 CEK/IV
        if not nonce:
            nonce = self._csprng(16).hex()  # F9：CSPRNG nonce
        wire: Optional[bytes] = None
        encrypt_header: Optional[str] = None
        if level == "L2":
            plaintext = self._normalize_body(body)
            if not plaintext:
                raise ConfigurationError("L2 封装需要明文 body")
            wire, encrypt_header = seal_l2(self._suite, self._wrap_pub, plaintext, self._csprng)
        else:
            wire = self._normalize_body(body) or None

        headers: Dict[str, str] = {
            "x-wop-appkey": self._config.app_key,
            "x-wop-timestamp": str(_now_ms() if timestamp_ms is None else int(timestamp_ms)),
            "x-wop-nonce": nonce,
        }
        # ISV D-13：签名前写入，signedHeaders 自动包含；缺席时头集合与旧行为完全一致
        if resolved_sub_mch_id is not None:
            headers[_HEADER_SUB_MCH_ID] = resolved_sub_mch_id
        if wire is not None:
            # D2：有 body 必产 digest；I1：digest 必入 signedHeaders（下方签名集合即全部头）
            headers["x-wop-content-digest"] = build_digest_header(self._suite, wire)
        if encrypt_header is not None:
            headers["x-wop-encrypt"] = encrypt_header

        app_headers: Dict[str, str] = {}
        for name, value in (extra_headers or {}).items():
            low = name.strip().lower()
            if low in (_HEADER_REQUEST_ID, _HEADER_SUB_MCH_ID):
                # request_id 恒不入签（附录 I）；sub_mch_id 已在签名前由解析链写入。
                # 若此处再并入会覆盖已验证值 → 签名/身份不一致
                continue
            app_headers[low] = str(value).strip()

        auth = f"v1/{int(expired_seconds)}"
        canonical = build_canonical(
            auth, safe_method, path, query_string or "", canonical_headers(headers)
        )
        sig = sign(self._suite, self._signer, canonical.encode("utf-8"), csprng=self._csprng)
        headers["x-wop-sign"] = (
            f'{self._suite.security_req} {auth}/{";".join(sorted(iter(headers)))}/{b64url_encode(sig)}'
        )
        # requestId 透传头（附录 I）：在签名落盘**之后**写入，保证不在 signedHeaders 冻结清单中；
        # 商户未传（含 trim 后为空）→ 缺省生成，最终头恒存在
        headers[_HEADER_REQUEST_ID] = resolved_request_id or request_id_generator()
        if isinstance(api_route, str):
            headers["x-wop-api-env"] = api_route
        elif api_route is not None:
            headers["x-wop-api-ver"] = str(api_route)
        # 附录 I/I3 日志义务：INFO 级打印最终透传头值，供网关 AccessLog 关联排查
        _OUT_LOG.info("x-wop-request-id=%s %s %s", headers[_HEADER_REQUEST_ID], safe_method, path)
        out: Dict[str, str] = dict(headers)
        if wire is not None:
            out.setdefault("content-type", "application/json")
        out |= app_headers
        return RequestDraft(safe_method, path, out, wire, level)

    @staticmethod
    def _normalize_body(body: Optional[BodyInput]) -> bytes:
        if body is None:
            return b""
        if isinstance(body, bytes):
            return body
        if isinstance(body, str):
            try:
                return body.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ConfigurationError(f"body 文本不是合法 UTF-8：{exc}") from exc
        is_dc = is_dataclass(body) and not isinstance(body, type)
        if not (is_dc or isinstance(body, (dict, list, tuple, Decimal, datetime, date))):
            raise ConfigurationError(
                f"body 仅接受 bytes/str/dataclass/dict/list/tuple/Decimal/datetime/date，实际 {type(body).__name__}"
            )
        try:
            value: object = asdict(body) if is_dc else body
            return body_json.dumps(value).encode("utf-8")
        except (TypeError, ValueError, RecursionError, MemoryError, OverflowError) as exc:
            raise ConfigurationError(f"body JSON 编码失败：{exc}") from exc

    # ---------- 入向 ----------

    def verify_response(
        self,
        headers: Dict[str, str],
        body: bytes,
        path: str,
        method: str = "POST",
        query_string: str = "",
    ) -> VerifyResult:
        """校验平台响应（F6 顺序固定）。path/query_string = 触发本次请求的 URI。"""
        lower = {str(k).lower().strip(): str(v).strip() for k, v in (headers or {}).items()}
        try:
            return self._verify_flow(lower, body, path, method.upper(), query_string or "")
        except (SignatureVerifyError, DecryptError, ProtocolFormatError, DigestMismatchError,
                DekConsistencyError, UnsupportedSuiteError, SuiteParseError) as exc:
            return VerifyResult(ok=False, reason=str(exc), error=exc)

    def verify_callback(
        self, headers: Dict[str, str], body: bytes, callback_path: str
    ) -> VerifyResult:
        """校验平台回调（URI 取回调 path，方法恒 POST）。"""
        return self.verify_response(headers, body, callback_path, method="POST")

    def execute(
        self,
        method: str,
        path: str,
        body: Optional[BodyInput] = None,
        *,
        level: str = "L0",
        request_id: Optional[str] = None,
        sub_mch_id: Optional[str] = None,
        api_route: Optional[Union[Literal["prod", "gray", "draft"], int]] = None,
        server_root: Optional[str] = None,
    ) -> VerifyResult:
        """一站式：签名 → 发送 → 非 2xx 拦截 → 验签解密（§2 execute 语义）。

        body 输入域与 build_request 相同：空 bytes/空 str = 无 body；bytes/str 原文；
        dataclass、dict、list、tuple、Decimal、datetime、date 编码为紧凑 UTF-8 JSON。
        server_root 请求级网关覆盖（§6.1/K3）：trim 后非空时候选集 = [归一化覆盖地址]，
        本笔关闭备用网关与重试，失败异常原样上抛（不包装 K22）；校验/归一化口径与
        加载期 serverRoot 相同，非法抛 configuration。trim 后为空 = 未覆盖。
        """
        if self._transport is None or self._sdk_config is None:
            raise ConfigurationError("execute 需要经 from_config/default_client 构造的客户端")
        validate_api_path(path)
        override_root = None
        if server_root is not None and server_root.strip():
            override_root = validate_gateway_url(server_root, "serverRoot")
        draft = self.build_request(
            method,
            path,
            body,
            level=level,
            expired_seconds=self._sdk_config.expired_seconds,
            request_id=request_id,
            sub_mch_id=sub_mch_id,
            api_route=api_route,
        )
        response = self._send_with_failover(draft, override_root)
        if not 200 <= response.status < 300:
            body_len = len(response.body or b"")
            raise WopGatewayResponseError(
                f"WOP 网关返回 HTTP {response.status}（响应体 {body_len} 字节）",
                response.status,
                response.body,
            )
        return self.verify_response(response.headers, response.body, path, method=draft.method)

    def _send_with_failover(self, draft, override_root=None):
        """按候选集投递，仅在 pre-send 失败时切下一台（§7.3/K4）。

        签名覆盖的是 path 而非 host，故同一份 draft 可投递到任意候选网关，
        重试不改变签名语义。读超时（body 已发出）、HTTP 状态码、协议类错误
        一律不重试——非幂等 POST 重复提交风险。

        未配备用网关时单候选显式下发该地址：不重试、底层异常原样上抛（不包装成
        K22 消息）。override_root（请求级 server_root 覆盖）时候选集 = [覆盖地址]，
        走同一单候选路径，本笔天然关闭 Failover。
        """
        # 函数内 import：transports 反向依赖本模块的 RequestDraft，模块级会成环
        from .transports import TransportFailure, failover_candidates, send_draft

        sdk_config = self._sdk_config
        if override_root is not None:
            candidates = [override_root]
        else:
            candidates = failover_candidates(sdk_config.server_root, sdk_config.backup_server_roots)
        if not candidates:
            raise ConfigurationError("网关地址缺失：候选集为空")
        if len(candidates) == 1:
            return send_draft(self._transport, candidates[0], draft)
        max_retry = sdk_config.http_client.max_retry_count
        max_attempts = 1 + min(max_retry, max(0, len(candidates) - 1))
        last: Optional[BaseException] = None
        attempted = 0
        for root in candidates:
            if attempted >= max_attempts:
                break
            attempt = draft if attempted == 0 else _without_host_header(draft)
            attempted += 1
            try:
                return send_draft(self._transport, root, attempt)
            except TransportFailure as exc:
                if exc.phase != "connect":
                    raise
                last = exc
        raise TransportFailure(
            _exhausted_message(attempted, len(candidates), max_retry),
            phase="connect",
            cause=last,
        )

    def _verify_flow(
        self, lower: Dict[str, str], body: bytes, path: str, method: str, query_string: str
    ) -> VerifyResult:
        sign_header = lower.get("x-wop-sign")
        if not sign_header:
            raise ProtocolFormatError("x-wop-sign 头缺席")
        suite_part, sep, rest = sign_header.partition(" ")
        if not suite_part or not sep or not rest:
            raise ProtocolFormatError("x-wop-sign 应为 '<securityReq> <authString>/<signedHeaders>/<signature>'")
        segs = rest.split("/")
        if len(segs) != 4:
            raise ProtocolFormatError(
                "x-wop-sign 应为 <protocolVersion>/<expiredSeconds>/<signedHeaders>/<signature> 四段"
            )
        version, _expired, signed_names, sig_b64u = segs
        if version != "v1":
            raise ProtocolFormatError("不支持的协议版本：%r" % version)
        req_suite = parse_suite(suite_part)  # 解析类/支持类错误明确
        if req_suite.security_req != self._suite.security_req:
            raise UnsupportedSuiteError(
                f"响应声明套件 {suite_part} 与商户配置 {self._suite.security_req} 不符"
            )
        # F6 ①前置结构校验（公开协议知识，明确拒绝，先于验签；spec:interop-v1 n09/n10/n15）：
        # D2 有 body 必传 digest；I1 digest 必入 signedHeaders；无 body 不得携带 digest。
        digest_header = lower.get("x-wop-content-digest")
        if body:
            if digest_header is None:
                raise DigestMismatchError("有响应体但缺少 x-wop-content-digest")
            if "x-wop-content-digest" not in signed_names.split(";"):
                raise ProtocolFormatError("x-wop-content-digest 未列入 signedHeaders（I1）")
        elif digest_header is not None:
            raise ProtocolFormatError("无响应体不应携带 x-wop-content-digest")
        sig = _strict_decode_signature(sig_b64u)
        auth = f"{version}/{_expired}"
        signed: Dict[str, str] = {}
        for name in signed_names.split(";"):
            if name not in lower:
                raise ProtocolFormatError(f"签名声明的头在响应中缺席：{name}")
            signed[name] = lower[name]
        canonical = build_canonical(auth, method, path, query_string, canonical_headers(signed))
        # F6 ②先验签（I2：先验签后解密）
        verify(req_suite, self._wrap_pub, canonical.encode("utf-8"), sig)
        # F6 ③digest 复核（D2：有 body 必传；对象 = wire 原始字节）
        if body:
            verify_digest_header(self._suite, lower.get("x-wop-content-digest"), body)
        enc = lower.get("x-wop-encrypt")
        if enc is None:
            return VerifyResult(ok=True, plaintext=body)  # L0
        # F6 ④⑤⑥ DEK 解包 → alg 族比对 → bulk 解密（envelope.open_l2 内序）
        if not enc.startswith(_DEK_PREFIX):
            raise ProtocolFormatError(f"x-wop-encrypt 头格式错误：应为 {_DEK_PREFIX}<base64url>")
        plaintext = open_l2(self._suite, self._signer, body, enc[len(_DEK_PREFIX):])
        return VerifyResult(ok=True, plaintext=plaintext)


def _exhausted_message(attempted: int, candidate_count: int, max_retry: int) -> str:
    """K22：Failover 耗尽消息，区分「全部候选已尝试」与「达重试上限」。"""
    if attempted < candidate_count:
        return f"网关地址不可用（已尝试 {attempted} 个，已达重试上限 {max_retry}）"
    return f"全部网关地址不可用（已尝试 {attempted} 个）"


def _strict_decode_signature(sig_b64u: str) -> bytes:
    """签名严格解码（F7：拒 '=' / 字母表外字符）；失败归解析类。"""
    from .encoding import b64url_decode

    try:
        return b64url_decode(sig_b64u)
    except ValueError as exc:
        raise ProtocolFormatError(f"签名编码非法：{exc}") from exc
