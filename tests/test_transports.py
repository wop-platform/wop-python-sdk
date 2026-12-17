# -*- coding: utf-8 -*-
"""传输层测试：Transport 协议、urllib 适配器（monkeypatch urlopen）、
httpx/requests peer 适配器（fake 模块注入）、未装依赖时的清晰报错、
11MB 响应体上限（边界可过 / 越界即拒 / 流式中断）。"""
import errno
import http.client
import io
import socket
import sys
import types
import urllib.error
from unittest import mock

import pytest

from wop_sdk.client import RequestDraft
from wop_sdk.errors import ProtocolFormatError
from wop_sdk.transports import (
    MAX_RESPONSE_BYTES,
    _READ_CHUNK,
    HttpResponse,
    TransportFailure,
    UrllibTransport,
    send_draft,
)
from wop_sdk.transports.httpx_transport import HttpxTransport
from wop_sdk.transports.requests_transport import RequestsTransport
from wop_sdk.transports.urllib_transport import _NoRedirectHandler


def _named_exc(name):
    """动态异常类型（按 __name__ 匹配归一化判据，避免依赖 peer 真库）。"""
    return type(name, (Exception,), {})()


class TestSendDraft:
    def test_url_join_and_pass_through(self):
        draft = RequestDraft("POST", "/gateway/x", {"x-wop-appkey": "ak"}, b"{}", "L0")
        captured = {}

        class FakeTransport:
            def send(self, method, url, headers, body):
                captured.update(method=method, url=url, headers=headers, body=body)
                return HttpResponse(200, {}, b"ok")

        resp = send_draft(FakeTransport(), "https://gw.example.com/", draft)
        assert resp.status == 200 and resp.body == b"ok"
        assert captured["url"] == "https://gw.example.com/gateway/x"
        assert captured["method"] == "POST"
        assert captured["headers"] is draft.headers
        assert captured["body"] == b"{}"

    def test_no_body_sends_none(self):
        draft = RequestDraft("GET", "/q", {}, None, "L0")

        class FakeTransport:
            def send(self, method, url, headers, body):
                assert body is None
                return HttpResponse(204, {}, b"")

        send_draft(FakeTransport(), "https://gw", draft)


def _ok_response(status=200, body=b'{"ok":1}', headers=None):
    resp_obj = mock.MagicMock()
    resp_obj.status = status
    resp_obj.headers = headers if headers is not None else {}
    # 流式语义：read(n) 返回至多 n 字节，EOF 返回 b""
    remaining = memoryview(body)

    def _read(size):
        nonlocal remaining
        chunk = bytes(remaining[:size])
        remaining = remaining[size:]
        return chunk

    resp_obj.read.side_effect = _read
    resp_obj.__enter__.return_value = resp_obj
    resp_obj.__exit__.return_value = False
    return resp_obj


class TestUrllibTransport:
    def test_success(self):
        resp_obj = _ok_response(200, b'{"ok":1}', {"Content-Type": "application/json", "X-Wop-Sign": "sig"})
        with mock.patch("wop_sdk.transports.urllib_transport._open", return_value=resp_obj):
            resp = UrllibTransport().send("POST", "https://gw/p", {"a": "b"}, b"body")
        assert resp.status == 200
        assert resp.body == b'{"ok":1}'
        assert resp.headers == {"content-type": "application/json", "x-wop-sign": "sig"}

    def test_http_error_returns_body(self):
        err = urllib.error.HTTPError(
            "url", 404, "Not Found", hdrs={"X-E": "1"}, fp=io.BytesIO(b'{"err":1}')
        )
        with mock.patch("wop_sdk.transports.urllib_transport._open", side_effect=err):
            resp = UrllibTransport().send("GET", "https://gw/p", {}, None)
        assert resp.status == 404
        assert resp.body == b'{"err":1}'
        assert resp.headers == {"x-e": "1"}

    def test_request_headers_and_body_applied(self):
        resp_obj = _ok_response()
        with mock.patch("wop_sdk.transports.urllib_transport._open", return_value=resp_obj) as opened:
            UrllibTransport().send("POST", "https://gw/p", {"x-wop-appkey": "ak"}, b"b")
        req = opened.call_args[0][0]
        assert req.get_header("X-wop-appkey") == "ak"
        assert req.data == b"b"

    def test_timeout_wired_to_urlopen(self):
        # 评审修复项：urlopen 无 timeout 可无限挂起——显式毫秒入参换算秒传 urlopen
        resp_obj = _ok_response()
        with mock.patch("wop_sdk.transports.urllib_transport._open", return_value=resp_obj) as opened:
            UrllibTransport(timeout_ms=2500).send("GET", "https://gw/p", {}, None)
        assert opened.call_args[0][1] == 2.5  # _open(req, timeout_s)
        # 未配置时缺省 = 配置模型 readTimeoutMs 默认值（30s）
        from wop_sdk.config import HttpClientSettings

        assert UrllibTransport()._timeout_s == HttpClientSettings.read_timeout / 1000


class _UrllibLimit:
    """urllib 上限边界：sized（有限总量）/ endless（无限流）两种 read 侧写。"""

    @staticmethod
    def _sized_read(total):
        state = {"remaining": total}

        def read(size):
            take = min(size, state["remaining"])
            state["remaining"] -= take
            return b"x" * take if take else b""

        return read

    @staticmethod
    def _endless_read(counter):
        def read(size):
            counter["count"] += 1
            return b"x" * size

        return read


class TestUrllibTransportLimit:
    def test_at_limit_passes(self):
        # 恰 11MB：等于上限不算越界
        resp_obj = _ok_response(200, b"", {})
        resp_obj.read.side_effect = _UrllibLimit._sized_read(MAX_RESPONSE_BYTES)
        with mock.patch("wop_sdk.transports.urllib_transport._open", return_value=resp_obj):
            resp = UrllibTransport().send("GET", "https://gw/p", {}, None)
        assert len(resp.body) == MAX_RESPONSE_BYTES

    def test_over_limit_rejected_immediately(self):
        reads = {"count": 0}
        resp_obj = _ok_response(200, b"", {})
        resp_obj.read.side_effect = _UrllibLimit._endless_read(reads)
        with mock.patch("wop_sdk.transports.urllib_transport._open", return_value=resp_obj):
            with pytest.raises(ProtocolFormatError):
                UrllibTransport().send("GET", "https://gw/p", {}, None)
        # 无限流也能返回 → 读取中流式计数生效；恰在累计首次越界的 chunk 处中断
        assert (reads["count"] - 1) * _READ_CHUNK <= MAX_RESPONSE_BYTES
        assert reads["count"] * _READ_CHUNK > MAX_RESPONSE_BYTES


class _FakeHttpxStream:
    def __init__(self, status_code=201, headers=None, body=b"resp"):
        self.status_code = status_code
        self.headers = headers if headers is not None else {"X-Wop-Sign": "s"}
        self._body = body

    def iter_bytes(self, chunk_size=None):
        size = chunk_size or _READ_CHUNK
        mv = memoryview(self._body)
        for i in range(0, len(mv), size):
            yield bytes(mv[i:i + size])

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class _FakeHttpxTimeout:
    """httpx.Timeout 桩：仅记录构造参数。"""

    def __init__(self, **kwargs):
        self.kwargs = kwargs


class _FakeHttpx:
    def __init__(self):
        self.calls = []

    def close(self):
        pass

    def stream(self, method, url, headers=None, content=None, **kwargs):
        self.calls.append((method, url, headers, content))
        return _FakeHttpxStream()


class TestHttpxTransport:
    def test_send(self, monkeypatch):
        fake_mod = types.ModuleType("httpx")
        fake_mod.Timeout = _FakeHttpxTimeout
        fake_client = _FakeHttpx()
        fake_mod.Client = lambda **kwargs: fake_client
        monkeypatch.setitem(sys.modules, "httpx", fake_mod)
        with HttpxTransport() as t:
            resp = t.send("POST", "https://gw/p", {"h": "1"}, b"body")
        assert (resp.status, resp.body, resp.headers) == (201, b"resp", {"x-wop-sign": "s"})
        assert fake_client.calls[0][2] == {"h": "1"}

    def test_client_gets_full_timeout_and_no_redirects(self, monkeypatch):
        """构造参数断言：超时四元组显式下发 + 禁跟随重定向（§7.3/§7.4）。

        httpx 二元组只设 connect/read，write/pool 落 None（无超时，可永久挂起）。
        """
        captured = {}
        fake_mod = types.ModuleType("httpx")
        fake_mod.Timeout = _FakeHttpxTimeout
        fake_mod.Client = lambda **kwargs: (captured.update(client=kwargs), _FakeHttpx())[1]
        monkeypatch.setitem(sys.modules, "httpx", fake_mod)
        HttpxTransport(connect_timeout_ms=10_000, read_timeout_ms=30_000)

        assert captured["client"]["follow_redirects"] is False
        assert captured["client"]["timeout"].kwargs == {
            "connect": 10.0,
            "read": 30.0,
            "write": 30.0,
            "pool": 30.0,
        }

    def test_missing_dependency_clear_error(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "httpx", None)  # import httpx → ImportError
        with pytest.raises(ImportError, match="httpx"):
            HttpxTransport()


class TestHttpxTransportLimit:
    def _transport_with(self, monkeypatch, chunks_factory):
        fake_mod = types.ModuleType("httpx")
        fake_mod.Timeout = _FakeHttpxTimeout
        fake_client = _FakeHttpx()
        stream = _FakeHttpxStream(body=b"")

        def iter_bytes(chunk_size=None):
            yield from chunks_factory(chunk_size or _READ_CHUNK)

        stream.iter_bytes = iter_bytes
        fake_client.stream = lambda *a, **k: stream
        fake_mod.Client = lambda **kwargs: fake_client
        monkeypatch.setitem(sys.modules, "httpx", fake_mod)
        return HttpxTransport()

    def test_at_limit_passes(self, monkeypatch):
        t = self._transport_with(monkeypatch, lambda size: [b"x" * MAX_RESPONSE_BYTES])
        resp = t.send("GET", "https://gw/p", {}, None)
        assert len(resp.body) == MAX_RESPONSE_BYTES

    def test_over_limit_rejected_immediately(self, monkeypatch):
        reads = {"count": 0}

        def endless_chunks(size):
            while True:
                reads["count"] += 1
                yield b"x" * size

        t = self._transport_with(monkeypatch, endless_chunks)
        with pytest.raises(ProtocolFormatError):
            t.send("GET", "https://gw/p", {}, None)
        assert (reads["count"] - 1) * _READ_CHUNK <= MAX_RESPONSE_BYTES
        assert reads["count"] * _READ_CHUNK > MAX_RESPONSE_BYTES


class _FakeRequestsResponse:
    def __init__(self, status_code=200, headers=None, body=b"r"):
        self.status_code = status_code
        self.headers = headers if headers is not None else {"X-Wop-Sign": "s"}
        self._body = body
        self.closed = False

    def iter_content(self, chunk_size=1):
        mv = memoryview(self._body)
        for i in range(0, len(mv), chunk_size):
            yield bytes(mv[i:i + chunk_size])

    def close(self):
        self.closed = True


class _FakeRequests:
    def __init__(self, response=None):
        self.calls = []
        self.stream_flags = []
        self._response = response if response is not None else _FakeRequestsResponse()

    def close(self):
        pass

    def request(self, method, url, headers=None, data=None, stream=False, **kwargs):
        self.calls.append((method, url, headers, data))
        self.stream_flags.append(stream)
        self.request_kwargs = kwargs
        return self._response


class TestRequestsTransport:
    def test_send(self, monkeypatch):
        fake_mod = types.ModuleType("requests")
        fake = _FakeRequests()
        fake_mod.Session = lambda: fake
        fake_mod.request = fake.request
        monkeypatch.setitem(sys.modules, "requests", fake_mod)
        with RequestsTransport() as t:
            resp = t.send("GET", "https://gw/q", {"h": "1"}, None)
        assert (resp.status, resp.body) == (200, b"r")
        assert fake.calls[0][3] is None
        assert fake.stream_flags == [True]  # 流式拉取，不整体缓冲

    def test_request_wires_timeout_and_no_redirects(self, monkeypatch):
        """构造参数断言：超时 (connect, read) 下发 + 禁跟随重定向（§7.3/§7.4）。"""
        fake_mod = types.ModuleType("requests")
        fake = _FakeRequests()
        fake_mod.Session = lambda: fake
        monkeypatch.setitem(sys.modules, "requests", fake_mod)
        with RequestsTransport(connect_timeout_ms=10_000, read_timeout_ms=30_000) as t:
            t.send("GET", "https://gw/q", {}, None)
        assert fake.request_kwargs["timeout"] == (10.0, 30.0)
        assert fake.request_kwargs["allow_redirects"] is False

    def test_missing_dependency_clear_error(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "requests", None)
        with pytest.raises(ImportError, match="requests"):
            RequestsTransport()


class TestRequestsTransportLimit:
    def test_at_limit_passes(self, monkeypatch):
        fake_mod = types.ModuleType("requests")
        fake = _FakeRequests(response=_FakeRequestsResponse(body=b"x" * MAX_RESPONSE_BYTES))
        fake_mod.Session = lambda: fake
        monkeypatch.setitem(sys.modules, "requests", fake_mod)
        with RequestsTransport() as t:
            resp = t.send("GET", "https://gw/q", {}, None)
        assert len(resp.body) == MAX_RESPONSE_BYTES

    def test_over_limit_rejected_and_response_closed(self, monkeypatch):
        reads = {"count": 0}

        def endless_chunks(size):
            while True:
                reads["count"] += 1
                yield b"x" * size

        response = _FakeRequestsResponse()
        response.iter_content = lambda chunk_size=1: endless_chunks(chunk_size)
        fake_mod = types.ModuleType("requests")
        fake = _FakeRequests(response=response)
        fake_mod.Session = lambda: fake
        monkeypatch.setitem(sys.modules, "requests", fake_mod)
        t = RequestsTransport()
        with pytest.raises(ProtocolFormatError):
            t.send("GET", "https://gw/q", {}, None)
        assert response.closed  # 越界中断也释放连接
        assert (reads["count"] - 1) * _READ_CHUNK <= MAX_RESPONSE_BYTES
        assert reads["count"] * _READ_CHUNK > MAX_RESPONSE_BYTES


# ---------------- 传输阶段归一化（§7.3/K4） ----------------
# PR 新增 phase 分类代码的覆盖：各适配器把原生异常按 pre-send("connect") /
# 已发出("sent") 归一为 TransportFailure。

class TestUrllibPhaseClassification:
    def _send_raising(self, exc):
        with mock.patch("wop_sdk.transports.urllib_transport._open", side_effect=exc):
            with pytest.raises(TransportFailure) as ei:
                UrllibTransport().send("POST", "https://gw/p", {}, None)
        return ei.value

    def test_connection_refused_is_connect(self):
        err = urllib.error.URLError(ConnectionRefusedError())
        assert self._send_raising(err).phase == "connect"

    def test_gaierror_is_connect(self):
        err = urllib.error.URLError(socket.gaierror())
        assert self._send_raising(err).phase == "connect"

    def test_enetunreach_ehostunreach_are_connect(self):
        # 用平台常量而非 Linux 字面值：macOS 上 ENETUNREACH=51 / EHOSTUNREACH=65
        for code in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            err = urllib.error.URLError(OSError(code, "unreachable"))
            assert self._send_raising(err).phase == "connect"

    def test_other_oserror_is_sent(self):
        # errno 32（EPIPE）不在 pre-send 白名单 → sent；
        # 不能用 111：ECONNREFUSED 属连接失败，分类器正确判 connect
        err = urllib.error.URLError(OSError(32, "broken pipe"))
        assert self._send_raising(err).phase == "sent"

    def test_wrapped_timeout_is_sent(self):
        # 实测：连接超时与写请求体超时同为 URLError(reason=TimeoutError)，阶段不可判别
        # → 按 K4 fail-safe 归 sent（写阶段超时意味着字节可能已开始写出）
        err = urllib.error.URLError(socket.timeout("timed out"))
        assert self._send_raising(err).phase == "sent"

    def test_bare_timeout_is_sent(self):
        # 实测：读超时抛裸 TimeoutError（不经 URLError 包装）→ 请求已发出，不可重试
        assert self._send_raising(socket.timeout("read timed out")).phase == "sent"

    def test_read_timeout_wired_to_sent(self):
        # 读超时经 urlopen 直接抛（非 URLError 包装）→ 单独 except 分支，phase=sent
        with mock.patch("wop_sdk.transports.urllib_transport._open", side_effect=socket.timeout()):
            with pytest.raises(TransportFailure) as ei:
                UrllibTransport().send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "sent"


class TestHttpxTransportPhase:
    def test_connect_error_is_connect(self, monkeypatch):
        fake_mod = types.ModuleType("httpx")
        fake_mod.Timeout = _FakeHttpxTimeout
        fake_mod.Client = lambda **kwargs: _FailingHttpx(_named_exc("ConnectError"))
        monkeypatch.setitem(sys.modules, "httpx", fake_mod)
        with pytest.raises(TransportFailure) as ei:
            HttpxTransport().send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "connect"

    def test_connect_timeout_is_connect(self, monkeypatch):
        # ConnectTimeout 在连接阶段抛出、请求未发出 → 可切备用（裁决：与 Java 对齐）
        fake_mod = types.ModuleType("httpx")
        fake_mod.Timeout = _FakeHttpxTimeout
        fake_mod.Client = lambda **kwargs: _FailingHttpx(_named_exc("ConnectTimeout"))
        monkeypatch.setitem(sys.modules, "httpx", fake_mod)
        with pytest.raises(TransportFailure) as ei:
            HttpxTransport().send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "connect"

    def test_other_exception_is_sent(self, monkeypatch):
        fake_mod = types.ModuleType("httpx")
        fake_mod.Timeout = _FakeHttpxTimeout
        fake_mod.Client = lambda **kwargs: _FailingHttpx(_named_exc("ReadTimeout"))
        monkeypatch.setitem(sys.modules, "httpx", fake_mod)
        with pytest.raises(TransportFailure) as ei:
            HttpxTransport().send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "sent"

    def test_sdk_error_pass_through(self, monkeypatch):
        fake_mod = types.ModuleType("httpx")
        fake_mod.Timeout = _FakeHttpxTimeout
        fake_mod.Client = lambda **kwargs: _FailingHttpx(ProtocolFormatError("越界"), call_stage="stream")
        monkeypatch.setitem(sys.modules, "httpx", fake_mod)
        with pytest.raises(ProtocolFormatError):
            HttpxTransport().send("GET", "https://gw/p", {}, None)


class TestRequestsTransportPhase:
    def _transport(self, monkeypatch, exc):
        fake_mod = types.ModuleType("requests")
        fake_mod.Session = lambda: _FailingRequests(exc)
        monkeypatch.setitem(sys.modules, "requests", fake_mod)
        return RequestsTransport()

    def test_connect_timeout_is_connect(self, monkeypatch):
        # ConnectTimeout 在连接阶段抛出、请求未发出 → 可切备用（裁决：与 Java 对齐）
        with pytest.raises(TransportFailure) as ei:
            self._transport(monkeypatch, _named_exc("ConnectTimeout")).send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "connect"

    def test_proxy_error_is_connect(self, monkeypatch):
        with pytest.raises(TransportFailure) as ei:
            self._transport(monkeypatch, _named_exc("ProxyError")).send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "connect"

    def test_connection_error_is_sent(self, monkeypatch):
        with pytest.raises(TransportFailure) as ei:
            self._transport(monkeypatch, _named_exc("ConnectionError")).send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "sent"

    def test_read_timeout_is_sent(self, monkeypatch):
        with pytest.raises(TransportFailure) as ei:
            self._transport(monkeypatch, _named_exc("ReadTimeout")).send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "sent"

    def test_sdk_error_pass_through(self, monkeypatch):
        with pytest.raises(ProtocolFormatError):
            self._transport(monkeypatch, ProtocolFormatError("越界")).send("GET", "https://gw/p", {}, None)


class _FailingHttpx:
    def __init__(self, exc, call_stage="stream_context"):
        self._exc = exc
        self._stage = call_stage

    def close(self):
        pass

    def stream(self, method, url, headers=None, content=None, **kwargs):
        if self._stage == "stream":
            raise self._exc
        return _RaisingContext(self._exc)


class _RaisingContext:
    def __init__(self, exc):
        self._exc = exc

    def __enter__(self):
        raise self._exc

    def __exit__(self, *exc_info):
        return False


class _FailingRequests:
    def __init__(self, exc):
        self._exc = exc

    def close(self):
        pass

    def request(self, method, url, headers=None, data=None, stream=False, **kwargs):
        raise self._exc

class TestUrllibHTTPErrorBodyReadFailure:
    """HTTPError 分支里读响应体失败也必须归一为 TransportFailure（否则裸异常逸出）。"""

    def _err(self, body_raises):
        err = urllib.error.HTTPError(
            "url", 500, "Server Error", hdrs={"X-E": "1"}, fp=io.BytesIO(b"x")
        )
        err.read = mock.Mock(side_effect=body_raises)
        return err

    def test_body_read_timeout_becomes_sent_failure(self):
        err = self._err(socket.timeout("read timed out"))
        with mock.patch("wop_sdk.transports.urllib_transport._open", side_effect=err):
            with pytest.raises(TransportFailure) as ei:
                UrllibTransport().send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "sent"

    def test_body_read_protocol_error_passes_through(self):
        capped = mock.Mock(side_effect=ProtocolFormatError("越界"))
        err = urllib.error.HTTPError("url", 500, "e", hdrs={}, fp=io.BytesIO(b"x"))
        err.read = capped
        with mock.patch("wop_sdk.transports.urllib_transport._open", side_effect=err):
            with pytest.raises(ProtocolFormatError):
                UrllibTransport().send("GET", "https://gw/p", {}, None)


class TestUrllibBodyReadFailure:
    """成功路径读响应体的连接重置/截断必须归一为 sent（K4：请求已发出）。"""

    def _send_body_read_raising(self, raises):
        resp_obj = _ok_response(200, b"", {})
        resp_obj.read = mock.Mock(side_effect=raises)
        with mock.patch("wop_sdk.transports.urllib_transport._open", return_value=resp_obj):
            with pytest.raises(TransportFailure) as ei:
                UrllibTransport().send("GET", "https://gw/p", {}, None)
        return ei.value

    def test_connection_reset_becomes_sent_failure(self):
        assert self._send_body_read_raising(ConnectionResetError("conn reset")).phase == "sent"

    def test_incomplete_read_becomes_sent_failure(self):
        assert self._send_body_read_raising(http.client.IncompleteRead(b"abc")).phase == "sent"

    def test_error_body_read_incomplete_read_becomes_sent_failure(self):
        """HTTPError 分支读错误响应体被截断同样归一为 sent。"""
        err = urllib.error.HTTPError("url", 500, "e", hdrs={}, fp=io.BytesIO(b"x"))
        err.read = mock.Mock(side_effect=http.client.IncompleteRead(b"a"))
        with mock.patch("wop_sdk.transports.urllib_transport._open", side_effect=err):
            with pytest.raises(TransportFailure) as ei:
                UrllibTransport().send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "sent"


class _ScriptedRedirectHandler(urllib.request.BaseHandler):
    """http_open 脚本化：恒回 301 带 Location，并记录收到的请求 URL。

    复刻生产 opener 链（HTTPErrorProcessor + HTTPDefaultErrorHandler +
    _NoRedirectHandler），仅把 socket 层的 HTTPHandler 换成脚本。
    """

    def __init__(self):
        self.urls = []

    def http_open(self, req):  # noqa: ANN001
        self.urls.append(req.full_url)
        resp = urllib.response.addinfourl(
            io.BytesIO(b"moved"),
            # 小写键：HTTPRedirectHandler 按 "location" 精确取头，才能走到 redirect_request
            {"location": "https://elsewhere.example.com/p"},
            req.full_url,
            code=301,
        )
        resp.msg = "Moved Permanently"
        return resp


class TestUrllibNoRedirect:
    """§7.4：3xx 交由 HTTPErrorProcessor 原样上报，opener 不跟随 Location。"""

    def test_301_is_returned_not_followed(self):
        handler = _ScriptedRedirectHandler()
        opener = urllib.request.OpenerDirector()
        opener.add_handler(handler)
        opener.add_handler(urllib.request.HTTPErrorProcessor())
        opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
        opener.add_handler(_NoRedirectHandler())
        with mock.patch("wop_sdk.transports.urllib_transport._OPENER", opener):
            resp = UrllibTransport().send("GET", "http://gw.example.com/p", {}, None)
        assert resp.status == 301
        # 不跟随 Location：只发起对原地址的一次请求
        assert handler.urls == ["http://gw.example.com/p"]
        assert resp.headers["location"] == "https://elsewhere.example.com/p"


class TestRequestsConnectReasonClassification:
    """ConnectionError 需看 urllib3 内层原因：连接拒绝/DNS → connect，其余 → sent。"""

    def _transport(self, monkeypatch, exc):
        fake_mod = types.ModuleType("requests")
        fake_mod.Session = lambda: _FailingRequests(exc)
        monkeypatch.setitem(sys.modules, "requests", fake_mod)
        return RequestsTransport()

    def test_new_connection_error_is_connect(self, monkeypatch):
        inner = _named_exc("NewConnectionError")
        exc = type("ConnectionError", (Exception,), {})(inner)
        with pytest.raises(TransportFailure) as ei:
            self._transport(monkeypatch, exc).send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "connect"

    def test_name_resolution_error_is_connect(self, monkeypatch):
        inner = _named_exc("NameResolutionError")
        exc = type("ConnectionError", (Exception,), {})(inner)
        with pytest.raises(TransportFailure) as ei:
            self._transport(monkeypatch, exc).send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "connect"

    def test_nested_reason_attr_is_connect(self, monkeypatch):
        # urllib3 把原因放在 .reason 上（NewConnectionError 的父层形态）
        holder = type("ErrorHolder", (Exception,), {})()
        holder.reason = _named_exc("NameResolutionError")
        exc = type("ConnectionError", (Exception,), {})(holder)
        with pytest.raises(TransportFailure) as ei:
            self._transport(monkeypatch, exc).send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "connect"

    def test_connection_error_without_connect_reason_is_sent(self, monkeypatch):
        exc = type("ConnectionError", (Exception,), {})(_named_exc("ProtocolError"))
        with pytest.raises(TransportFailure) as ei:
            self._transport(monkeypatch, exc).send("GET", "https://gw/p", {}, None)
        assert ei.value.phase == "sent"
