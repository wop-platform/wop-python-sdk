# -*- coding: utf-8 -*-
"""requests peer 适配器（extras：``pip install 'wop-python-sdk[requests]'``）。"""
from typing import Dict, Optional

from . import HttpResponse, TransportFailure, _READ_CHUNK, read_capped
from ..config._models import HttpClientSettings as _HttpClientSettings
from ..errors import WopSdkError


class RequestsTransport:
    """requests 适配器；惰性导入，未安装时给出安装指引。

    请求带 ``stream=True``，响应经 ``iter_content`` 流式读取，累计超
    MAX_RESPONSE_BYTES（11MB）时即刻中断，不整体缓冲。

    超时按配置下发（``timeout=(connect, read)``）：缺省时 requests 无超时，连接或
    响应停滞会永久阻塞，Failover 也就没有机会切备用。
    """

    def __init__(
        self,
        session=None,
        connect_timeout_ms: int = _HttpClientSettings.connect_timeout,
        read_timeout_ms: int = _HttpClientSettings.read_timeout,
    ):
        try:
            import requests
        except ImportError as exc:  # pragma: no cover —— 视环境而定
            raise ImportError(
                "requests 未安装；peer 适配器请执行 pip install 'wop-python-sdk[requests]'"
            ) from exc
        self._session = session if session is not None else requests.Session()
        self._timeout = (connect_timeout_ms / 1000.0, read_timeout_ms / 1000.0)

    def send(
        self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]
    ) -> HttpResponse:
        try:
            resp = self._session.request(
                method,
                url,
                headers=headers,
                data=body,
                stream=True,
                timeout=self._timeout,
                allow_redirects=False,
            )
            try:
                data = read_capped(resp.iter_content(_READ_CHUNK))
            finally:
                resp.close()
            return HttpResponse(
                resp.status_code,
                {k.lower(): v for k, v in resp.headers.items()},
                data,
            )
        except WopSdkError:
            raise  # SDK 自有错误（含响应体超限的 ProtocolFormatError）原样上抛
        except Exception as exc:  # noqa: BLE001 —— 边界归一，见下
            raise _normalize(exc) from exc

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "RequestsTransport":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


def _normalize(exc: BaseException) -> TransportFailure:
    """requests 异常 → TransportFailure（§7.3/K4）。

    requests 用同一组异常类型覆盖不同阶段，必须看内层原因：

    - ``ConnectTimeout`` 按 §7.3/K4 fail-safe 归 ``sent``：Python 传输层的超时不
      判别阶段，宁可不切，也不冒非幂等 POST 重复提交风险；
    - ``ProxyError``、``ConnectionError`` 内层为 urllib3 ``NewConnectionError`` /
      ``NameResolutionError``（连接拒绝、DNS 失败）→ connect；
    - 其余（``ReadTimeout``、连接发出后被重置的 ``ProtocolError``、5xx 传输错）→ sent。

    无法识别内层原因时取 sent（fail-safe：宁可不切，也不冒非幂等 POST 重复提交风险）。
    """
    name = type(exc).__name__
    if name == "ProxyError":
        return TransportFailure(f"请求发送失败：{exc}", phase="connect", cause=exc)
    if name == "ConnectionError" and _is_connect_reason(getattr(exc, "args", ())):
        return TransportFailure(f"请求发送失败：{exc}", phase="connect", cause=exc)
    return TransportFailure(f"请求发送失败：{exc}", phase="sent", cause=exc)


def _is_connect_reason(args: tuple) -> bool:
    """沿 urllib3 原因链判定是否连接阶段失败（ConnectionError 不区分阶段）。"""
    for arg in args:
        for node in _cause_chain(arg):
            if type(node).__name__ in ("NewConnectionError", "NameResolutionError"):
                return True
            reason = getattr(node, "reason", None)
            if reason is not None and type(reason).__name__ in (
                "NewConnectionError",
                "NameResolutionError",
            ):
                return True
    return False


def _cause_chain(exc: object):
    """异常及其 ``args`` 内嵌异常（urllib3 把原因放在 args 元组里）。"""
    seen = set()
    stack = [exc]
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        yield node
        stack.extend(getattr(node, "args", ()))
