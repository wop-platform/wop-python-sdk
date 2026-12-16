# -*- coding: utf-8 -*-
"""stdlib urllib 适配器（零依赖，随主包交付）。"""
import socket
import urllib.error
import urllib.request
from typing import Dict, Iterator, Optional

from . import HttpResponse, TransportFailure, _READ_CHUNK, read_capped
from ..config._models import HttpClientSettings


def _classify_urllib_error(exc: BaseException) -> str:
    """把 urllib 原生异常映射为传输阶段（§7.3/K4）。

    urllib 的两个超时可区分（实测）：连接超时抛 ``URLError(reason=TimeoutError)``
    ——请求字节未写出，属 pre-send；读超时抛**裸** ``TimeoutError``（不经 URLError
    包装）——请求已发出，不可重试。故先看外壳类型，再退回 reason 判定。
    """
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, (TimeoutError, socket.timeout)):
        # 有 URLError 外壳 = 连接阶段超时；裸 TimeoutError = 读阶段超时
        return "connect" if isinstance(exc, urllib.error.URLError) else "sent"
    if isinstance(reason, (ConnectionRefusedError, socket.gaierror)):
        return "connect"
    if isinstance(reason, OSError) and getattr(reason, "errno", None) in (
        101,  # ENETUNREACH
        113,  # EHOSTUNREACH
    ):
        return "connect"
    return "sent"


def _urllib_chunks(resp) -> Iterator[bytes]:
    """resp.read(n) 循环取块，直至 EOF；配合 read_capped 流式限量。"""
    while True:
        if chunk := resp.read(_READ_CHUNK):
            yield chunk
        else:
            break


class UrllibTransport:
    """urllib.request 适配器；4xx/5xx 返回响应体而非抛异常（协议错误也在 body 里）。

    响应体按块流式读取并在累计超 MAX_RESPONSE_BYTES（11MB）时即刻中断。
    timeout_ms：读超时（毫秒），对齐配置模型 httpClient.readTimeoutMs；
    缺省取 HttpClientSettings.read_timeout（30s）——urlopen 缺省无超时可无限挂起。
    """

    def __init__(self, timeout_ms: int = HttpClientSettings.read_timeout) -> None:
        self._timeout_s = timeout_ms / 1000.0

    def send(
        self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]
    ) -> HttpResponse:
        req = urllib.request.Request(url, data=body, method=method)
        for name, value in headers.items():
            req.add_header(name, value)
        try:
            with urllib.request.urlopen(req, timeout=self._timeout_s) as resp:
                return HttpResponse(
                    resp.status,
                    {k.lower(): v for k, v in resp.headers.items()},
                    read_capped(_urllib_chunks(resp)),
                )
        except urllib.error.HTTPError as exc:
            return HttpResponse(
                exc.code,
                {k.lower(): v for k, v in exc.headers.items()},
                read_capped(_urllib_chunks(exc)),
            )
        except urllib.error.URLError as exc:
            raise TransportFailure(
                f"请求发送失败：{getattr(exc, 'reason', exc)}",
                phase=_classify_urllib_error(exc),
                cause=exc,
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise TransportFailure("请求发送失败：读超时", phase="sent", cause=exc) from exc
