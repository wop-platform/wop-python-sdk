# -*- coding: utf-8 -*-
"""stdlib urllib 适配器（零依赖，随主包交付）。"""
import errno
import http.client as _http_client
import socket
import urllib.error
import urllib.request
from typing import Dict, Iterator, Optional

from . import HttpResponse, TransportFailure, _READ_CHUNK, read_capped
from ..config._models import HttpClientSettings
from ..errors import WopSdkError


def _classify_urllib_error(exc: BaseException) -> str:
    """把 urllib 原生异常映射为传输阶段（§7.3/K4）。

    超时无法判别阶段（实测，Python 3.12）：连接超时与**写请求体**超时都抛
    ``URLError(reason=TimeoutError)``，读超时抛裸 ``TimeoutError``。写阶段超时
    意味着请求字节可能已开始写出，按 K4 fail-safe 归 ``sent``——宁可不切，
    也不冒非幂等 POST 重复提交风险。
    """
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "sent"
    if isinstance(reason, (ConnectionRefusedError, socket.gaierror)):
        return "connect"
    if isinstance(reason, OSError) and getattr(reason, "errno", None) in (
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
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
    不跟随重定向（§7.4）：opener 不含 HTTPRedirectHandler，3xx 原样作为状态码返回。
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
            with _open(req, self._timeout_s) as resp:
                return HttpResponse(
                    resp.status,
                    {k.lower(): v for k, v in resp.headers.items()},
                    read_capped(_urllib_chunks(resp)),
                )
        except urllib.error.HTTPError as exc:
            # 错误响应体读取同样可能失败（超时/连接中断），须归一为 TransportFailure
            try:
                data = read_capped(_urllib_chunks(exc))
            except WopSdkError:
                raise
            except (OSError, _http_client.HTTPException) as read_exc:
                raise TransportFailure(
                    f"请求发送失败：{read_exc}", phase="sent", cause=read_exc
                ) from read_exc
            return HttpResponse(
                exc.code,
                {k.lower(): v for k, v in exc.headers.items()},
                data,
            )
        except urllib.error.URLError as exc:
            raise TransportFailure(
                f"请求发送失败：{getattr(exc, 'reason', exc)}",
                phase=_classify_urllib_error(exc),
                cause=exc,
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise TransportFailure("请求发送失败：读超时", phase="sent", cause=exc) from exc
        except (OSError, _http_client.HTTPException) as exc:
            # 成功路径读响应体的连接重置/截断：请求已发出，归 sent 不切（K4）
            raise TransportFailure(f"请求发送失败：{exc}", phase="sent", cause=exc) from exc


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """§7.4：禁用重定向跟随，3xx 交由 HTTPErrorProcessor 原样上报。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102,ANN001
        return None


# 进程级 opener：不跟随后重定向 + 沿用环境代理设置（§7.4）
_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler(), _NoRedirectHandler()
)


def _open(req, timeout_s: float):
    return _OPENER.open(req, timeout=timeout_s)
