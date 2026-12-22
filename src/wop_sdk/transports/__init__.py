# -*- coding: utf-8 -*-
"""可插拔 HTTP 适配层（Q1 定稿）：协议核心零网络 IO，传输以独立模块交付。

- ``Transport``：协议接口，商户自带栈时可直接实现或消费 RequestDraft；
- ``send_draft``：RequestDraft → Transport（URL 拼接归此，适配器只面对完整请求）；
- ``MAX_RESPONSE_BYTES`` / ``read_capped``：响应体 11MB 上限，流式读取中生效；
- stdlib urllib 适配器随主包；httpx / requests 适配器为 peer 依赖（extras）。
"""
from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Protocol, runtime_checkable

from ..client import RequestDraft
from ..errors import ProtocolFormatError, WopSdkError

__all__ = [
    "HttpResponse",
    "MAX_RESPONSE_BYTES",
    "Transport",
    "TransportFailure",
    "UrllibTransport",
    "failover_candidates",
    "read_capped",
    "send_draft",
]

# 响应体上限 11MB：与网关 maxContentLength 及各语言 SDK（dotnet/Go 11<<20）对齐；
# 必须在读取过程中生效（流式计数），而非整体缓冲后检查
MAX_RESPONSE_BYTES = 11 << 20
_READ_CHUNK = 1 << 16


def read_capped(chunks: Iterable[bytes]) -> bytes:
    """流式消费响应体分块并累计；累计越上限即刻抛 ProtocolFormatError。

    逐块检查（读取过程中生效）：任何一 chunk 使累计超过 MAX_RESPONSE_BYTES 即中断，
    不再把无限/超大响应整体缓冲进内存。
    """
    buf = bytearray()
    for chunk in chunks:
        buf += chunk
        if len(buf) > MAX_RESPONSE_BYTES:
            raise ProtocolFormatError(
                "响应体超过传输层上限 %d 字节" % MAX_RESPONSE_BYTES
            )
    return bytes(buf)


@dataclass
class HttpResponse:
    """传输层归一响应：headers 键统一小写。"""

    status: int
    headers: Dict[str, str]
    body: bytes


class TransportFailure(WopSdkError):
    """传输层失败（§2.2 system 类），带传输阶段以判定 Failover 可重试性。

    ``phase`` 语义对齐 §7.3/K4：

    - ``"connect"``：连接尚未建立、请求字节未发出 —— 切备用网关无重复副作用；
    - ``"sent"``：请求字节已发出（含读响应阶段、读超时）—— 重试可能造成非幂等
      POST 重复提交，禁止 Failover。

    适配器须在边界把各 HTTP 栈的原生异常归一为本类；``phase`` 无法判别时取
    ``"sent"``（fail-safe：宁可不切，也不冒重复提交风险）。
    """

    category = "system"

    def __init__(self, message: str, phase: str = "sent", cause: Optional[BaseException] = None):
        super().__init__(message)
        self.phase = phase
        self.cause = cause


@runtime_checkable
class Transport(Protocol):
    def send(
        self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]
    ) -> HttpResponse:
        ...  # pragma: no cover —— Protocol 声明


def send_draft(transport: Transport, base_url: str, draft: RequestDraft) -> HttpResponse:
    """把 RequestDraft 交给 Transport：URL = base_url + path。"""
    url = base_url.rstrip("/") + draft.path
    return transport.send(draft.method, url, draft.headers, draft.wire_body)


def failover_candidates(primary: str, backups: Iterable[str]) -> list:
    """Failover 候选集：主网关固定优先 + 备用有序，去重保序（§7.3）。

    比较键按与 validate_gateway_url 同口径归一（host 小写、去显式默认端口、去尾
    斜杠）：builder / JSON 加载路径已经该层，直接构造 WopSdkConfig 时不经，
    ``https://gw/gw/`` 与 ``https://GW:443/gw`` 会被当成两个候选，对同一台网关多试一次。
    """
    seen = set()
    out = []
    for raw in (primary, *backups):
        root = raw.rstrip("/") if raw else ""
        if not root:
            continue
        key = _candidate_key(root)
        if key in seen:
            continue
        seen.add(key)
        out.append(root)
    return out


def _candidate_key(root: str) -> str:
    """候选去重键：host 小写、去显式默认端口；解析失败时原样作键。"""
    from urllib.parse import urlsplit  # 局部导入：避免模块级符号进入公共 API 快照

    try:
        parsed = urlsplit(root)
        port = parsed.port
    except ValueError:
        return root
    host = (parsed.hostname or "").lower()
    if not host:
        return root
    scheme = parsed.scheme.lower()
    default_port = {"http": 80, "https": 443}.get(scheme)
    if port is None or port == default_port:
        return f"{scheme}://{host}{parsed.path}"
    return f"{scheme}://{host}:{port}{parsed.path}"


from .urllib_transport import UrllibTransport  # noqa: E402  （置于 __all__ 定义后避免循环）
