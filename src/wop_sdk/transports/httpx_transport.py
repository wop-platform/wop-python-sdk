# -*- coding: utf-8 -*-
"""httpx peer 适配器（extras：``pip install 'wop-python-sdk[httpx]'``）。"""
from typing import Dict, Optional

from . import HttpResponse, TransportFailure, _READ_CHUNK, read_capped
from ..config._models import HttpClientSettings as _HttpClientSettings
from ..errors import WopSdkError


class HttpxTransport:
    """httpx.Client 适配器；惰性导入，未安装时给出安装指引。

    响应走 ``Client.stream`` + ``iter_bytes`` 流式读取，累计超
    MAX_RESPONSE_BYTES（11MB）时即刻中断，不整体缓冲。

    超时按配置下发：缺省时 httpx 默认 5s 连接 / 5s 读，与 config-spec 的
    10s / 30s 不一致；不传则 Failover 判据依据的超时也不是商户配置的那个。
    """

    def __init__(
        self,
        client=None,
        connect_timeout_ms: int = _HttpClientSettings.connect_timeout,
        read_timeout_ms: int = _HttpClientSettings.read_timeout,
    ):
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover —— 视环境而定
            raise ImportError(
                "httpx 未安装；peer 适配器请执行 pip install 'wop-python-sdk[httpx]'"
            ) from exc
        self._client = (
            client
            if client is not None
            else httpx.Client(
                # 写/池超时显式跟随读超时：httpx 二元组只设 connect/read，
                # write/pool 落 None（无超时，可永久挂起）
                timeout=httpx.Timeout(
                    connect=connect_timeout_ms / 1000.0,
                    read=read_timeout_ms / 1000.0,
                    write=read_timeout_ms / 1000.0,
                    pool=read_timeout_ms / 1000.0,
                ),
                follow_redirects=False,
            )
        )

    def send(
        self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]
    ) -> HttpResponse:
        try:
            with self._client.stream(
                method,
                url,
                headers=headers,
                content=body,
                follow_redirects=False,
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

    连接阶段（请求字节未发出，切备用无重复副作用）→ ``connect``：
    ``ConnectError``/``ConnectTimeout``/``ProxyError``（含其子类）。
    请求已发出 → ``sent``：``ReadTimeout``/``WriteTimeout`` 及其他——写阶段
    超时意味着请求字节可能已开始写出，读超时意味着请求已发出，重试都会
    造成非幂等 POST 重复提交。

    无法识别时取 sent（fail-safe：宁可不切，也不冒非幂等 POST 重复提交风险）。
    """
    name = type(exc).__name__
    phase = "connect" if name in ("ConnectError", "ConnectTimeout", "ProxyError") else "sent"
    return TransportFailure(f"请求发送失败：{exc}", phase=phase, cause=exc)
