# -*- coding: utf-8 -*-
"""requests peer 适配器（extras：``pip install 'wop-python-sdk[requests]'``）。"""
from typing import Dict, Optional

from . import HttpResponse, TransportFailure, _READ_CHUNK, read_capped
from ..errors import WopSdkError


class RequestsTransport:
    """requests 适配器；惰性导入，未安装时给出安装指引。

    请求带 ``stream=True``，响应经 ``iter_content`` 流式读取，累计超
    MAX_RESPONSE_BYTES（11MB）时即刻中断，不整体缓冲。
    """

    def __init__(self, session=None):
        try:
            import requests
        except ImportError as exc:  # pragma: no cover —— 视环境而定
            raise ImportError(
                "requests 未安装；peer 适配器请执行 pip install 'wop-python-sdk[requests]'"
            ) from exc
        self._session = session if session is not None else requests.Session()

    def send(
        self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]
    ) -> HttpResponse:
        try:
            resp = self._session.request(
                method, url, headers=headers, data=body, stream=True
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

    ``ConnectionError`` 覆盖连接拒绝/DNS 失败/网络不可达（requests 内部把
    ``ProtocolError`` 等也归入本类，无法再细分时按 ``sent`` 处理，即不重试）；
    ``ConnectTimeout`` 属 pre-send，``ReadTimeout`` 及其他一律 ``sent``。
    """
    name = type(exc).__name__
    if name in ("ConnectTimeout", "ProxyError"):
        return TransportFailure("请求发送失败：%s" % (exc,), phase="connect", cause=exc)
    if name == "ConnectionError":
        # requests.ConnectionError 同时涵盖连接期与"连接被对端重置"两种，保守按 sent
        return TransportFailure("请求发送失败：%s" % (exc,), phase="sent", cause=exc)
    return TransportFailure("请求发送失败：%s" % (exc,), phase="sent", cause=exc)
