# -*- coding: utf-8 -*-
"""httpx peer 适配器（extras：``pip install 'wop-python-sdk[httpx]'``）。"""
from typing import Dict, Optional

from . import HttpResponse, TransportFailure, _READ_CHUNK, read_capped
from ..errors import WopSdkError


class HttpxTransport:
    """httpx.Client 适配器；惰性导入，未安装时给出安装指引。

    响应走 ``Client.stream`` + ``iter_bytes`` 流式读取，累计超
    MAX_RESPONSE_BYTES（11MB）时即刻中断，不整体缓冲。
    """

    def __init__(self, client=None):
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover —— 视环境而定
            raise ImportError(
                "httpx 未安装；peer 适配器请执行 pip install 'wop-python-sdk[httpx]'"
            ) from exc
        self._client = client if client is not None else httpx.Client()

    def send(
        self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]
    ) -> HttpResponse:
        try:
            with self._client.stream(
                method, url, headers=headers, content=body
            ) as resp:
                data = read_capped(resp.iter_bytes(_READ_CHUNK))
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
        self._client.close()

    def __enter__(self) -> "HttpxTransport":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


def _normalize(exc: BaseException) -> TransportFailure:
    """httpx 异常 → TransportFailure（§7.3/K4）。

    ``ConnectError``/``ConnectTimeout``（含其子类）属 pre-send；``ReadTimeout``/
    ``WriteTimeout`` 及其他一律 ``sent``——读超时意味着请求已发出，重试会造成
    非幂等 POST 重复提交。
    """
    name = type(exc).__name__
    if name in ("ConnectError", "ConnectTimeout", "ProxyError"):
        return TransportFailure("请求发送失败：%s" % (exc,), phase="connect", cause=exc)
    return TransportFailure("请求发送失败：%s" % (exc,), phase="sent", cause=exc)
