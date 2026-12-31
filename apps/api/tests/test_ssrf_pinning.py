"""Regression tests for socket-level DNS pinning and SSRF protection."""

import socket
from typing import Iterable, List, Optional

import httpcore
import pytest

from core.errors import AppError
from core.ssrf_transport import (
    PinnedSSRFNetworkBackend,
    create_pinned_client,
    resolve_and_validate_ips,
)
from providers.anthropic_provider import AnthropicProvider
from providers.gemini_provider import GeminiProvider
from providers.openai_provider import OpenAICompatibleProvider


class _RecordingStream(httpcore.NetworkStream):
    def __init__(self, response_bytes: bytes, tls_hostnames: Optional[List[Optional[str]]] = None) -> None:
        self._buf = response_bytes
        self._pos = 0
        self.closed = False
        self._tls_hostnames = tls_hostnames

    def read(self, max_bytes: int, timeout: Optional[float] = None) -> bytes:
        if self._pos >= len(self._buf):
            return b""
        chunk = self._buf[self._pos : self._pos + max_bytes]
        self._pos += len(chunk)
        return chunk

    def write(self, buffer: bytes, timeout: Optional[float] = None) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    def start_tls(self, ssl_context, server_hostname: Optional[str] = None, timeout: Optional[float] = None):
        if self._tls_hostnames is not None:
            self._tls_hostnames.append(server_hostname)
        return self

    def get_extra_info(self, info: str):
        return None


class _RecordingBackend(httpcore.NetworkBackend):
    def __init__(self, raw_http_response: bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") -> None:
        self.connections: List[tuple[str, int]] = []
        self.tls_hostnames: List[Optional[str]] = []
        self._raw = raw_http_response

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Iterable] = None,
    ) -> httpcore.NetworkStream:
        self.connections.append((host, port))
        return _RecordingStream(self._raw, tls_hostnames=self.tls_hostnames)

    def connect_unix_socket(self, path: str, timeout: Optional[float] = None, socket_options=None):
        raise AssertionError("connect_unix_socket must never be called")

    def sleep(self, seconds: float) -> None:
        return None


def _fake_addrinfo(ips: List[str]):
    def _resolver(host, port, type=0, *args, **kwargs):
        out = []
        for ip in ips:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
            out.append((family, socket.SOCK_STREAM, 0, "", sockaddr))
        return out

    return _resolver


@pytest.mark.parametrize(
    "bad_ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.254",
        "100.100.100.200",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::10.0.0.1",
        "2002:7f00:0001::",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.2",
        "::ffff:100.64.0.10",
    ],
)
def test_pinned_backend_blocks_prohibited_ips(monkeypatch, bad_ip):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_addrinfo([bad_ip]))
    recorder = _RecordingBackend()
    backend = PinnedSSRFNetworkBackend(recorder)

    with pytest.raises(AppError) as exc:
        backend.connect_tcp("evil.example.com", 443)
    assert exc.value.code == "ssrf_blocked"
    assert recorder.connections == []


def test_pinned_backend_blocks_mixed_public_and_private_dns(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_addrinfo(["93.184.216.34", "10.0.0.1"]))
    recorder = _RecordingBackend()
    backend = PinnedSSRFNetworkBackend(recorder)

    with pytest.raises(AppError) as exc:
        backend.connect_tcp("dual.example.com", 443)
    assert exc.value.code == "ssrf_blocked"
    assert recorder.connections == []


def test_pinned_backend_blocks_dns_failure(monkeypatch):
    def _fail(*args, **kwargs):
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    recorder = _RecordingBackend()
    backend = PinnedSSRFNetworkBackend(recorder)

    with pytest.raises(AppError) as exc:
        backend.connect_tcp("nonexistent.example.com", 443)
    assert exc.value.code == "ssrf_dns_failed"
    assert recorder.connections == []


def test_pinned_backend_connects_to_numeric_validated_ip(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_addrinfo(["93.184.216.34"]))
    recorder = _RecordingBackend()
    client = create_pinned_client(backend=recorder)
    try:
        resp = client.get("http://example.com/test")
        assert resp.status_code == 200
        # Actual socket connection MUST receive the numeric validated IP, never the hostname
        assert recorder.connections == [("93.184.216.34", 80)]
        assert resp.request.headers["host"] == "example.com"
    finally:
        client.close()


def test_dns_rebinding_between_check_and_connect_is_blocked(monkeypatch):
    calls = {"count": 0}

    def _rebinding_resolver(host, port, type=0, *args, **kwargs):
        calls["count"] += 1
        # First lookup (validate_external_url) returns public IP; second lookup (socket connect) rebinds to metadata
        ip = "93.184.216.34" if calls["count"] == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", _rebinding_resolver)
    # First check passes
    assert resolve_and_validate_ips("rebind.example.com", 443) == ["93.184.216.34"]
    # Connect-time pinned lookup catches the rebound metadata IP before connecting
    recorder = _RecordingBackend()
    backend = PinnedSSRFNetworkBackend(recorder)
    with pytest.raises(AppError) as exc:
        backend.connect_tcp("rebind.example.com", 443)
    assert exc.value.code == "ssrf_blocked"
    assert recorder.connections == []


def test_pinned_backend_blocks_unix_socket():
    recorder = _RecordingBackend()
    backend = PinnedSSRFNetworkBackend(recorder)
    with pytest.raises(AppError) as exc:
        backend.connect_unix_socket("/var/run/docker.sock")
    assert exc.value.code == "ssrf_blocked"


def test_pinned_client_does_not_follow_redirects(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_addrinfo(["93.184.216.34"]))
    raw = (
        b"HTTP/1.1 302 Found\r\n"
        b"Location: http://169.254.169.254/latest/meta-data/\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    recorder = _RecordingBackend(raw_http_response=raw)
    client = create_pinned_client(backend=recorder)
    try:
        resp = client.get("http://example.com/start")
        assert resp.status_code == 302
        # Only one connection occurred; redirect target was never contacted
        assert recorder.connections == [("93.184.216.34", 80)]
    finally:
        client.close()


def test_all_providers_use_pinned_client_and_block_redirects(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_addrinfo(["93.184.216.34"]))
    created_clients = {"count": 0}

    def _fake_pinned_client(timeout=None, backend=None):
        created_clients["count"] += 1
        raw = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: http://127.0.0.1:8080/internal\r\n"
            b"Content-Length: 0\r\n\r\n"
        )
        return create_pinned_client(timeout=timeout, backend=_RecordingBackend(raw_http_response=raw))

    import providers.anthropic_provider as ap
    import providers.gemini_provider as gp
    import providers.openai_provider as op

    monkeypatch.setattr(op, "create_pinned_client", _fake_pinned_client)
    monkeypatch.setattr(ap, "create_pinned_client", _fake_pinned_client)
    monkeypatch.setattr(gp, "create_pinned_client", _fake_pinned_client)

    with pytest.raises(AppError) as e1:
        OpenAICompatibleProvider("sk-test", base_url="https://api.openai.com/v1").generate("hello")
    assert e1.value.code == "ssrf_redirect_blocked"

    with pytest.raises(AppError) as e2:
        AnthropicProvider("sk-test", base_url="https://api.anthropic.com").generate("hello")
    assert e2.value.code == "ssrf_redirect_blocked"

    with pytest.raises(AppError) as e3:
        GeminiProvider("sk-test", base_url="https://generativelanguage.googleapis.com").generate("hello")
    assert e3.value.code == "ssrf_redirect_blocked"

    assert created_clients["count"] == 3


def test_tls_sni_and_host_header_retain_original_hostname(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_addrinfo(["93.184.216.34"]))
    recorder = _RecordingBackend()
    client = create_pinned_client(backend=recorder)
    try:
        resp = client.get("https://api.example.com/v1/chat/completions")
        assert resp.status_code == 200
        # Socket connects to pinned numeric IP, NOT hostname
        assert recorder.connections == [("93.184.216.34", 443)]
        # TLS SNI / cert hostname verification MUST retain the original hostname
        assert recorder.tls_hostnames == ["api.example.com"]
        assert resp.request.headers["host"] == "api.example.com"
    finally:
        client.close()


def test_pinned_transport_uses_public_apis_and_enforces_tls_verification(monkeypatch):
    import inspect
    import ssl
    import httpx
    import core.ssrf_transport as st

    # Verify source contains NO private _pool or _network_backend attribute mutations
    src = inspect.getsource(st)
    assert "._pool" not in src
    assert "._network_backend" not in src
    assert "_transports" not in src

    transport = st.create_pinned_transport()
    try:
        assert isinstance(transport, httpx.BaseTransport)
        assert isinstance(transport.pool, httpcore.ConnectionPool)
    finally:
        transport.close()

    # Even if a caller passes a weakened SSLContext, PinnedSSRFTransport forces strict verification
    weak_ctx = ssl.create_default_context()
    weak_ctx.check_hostname = False
    weak_ctx.verify_mode = ssl.CERT_NONE
    strict_transport = st.PinnedSSRFTransport(ssl_context=weak_ctx)
    try:
        assert weak_ctx.check_hostname is True
        assert weak_ctx.verify_mode == ssl.CERT_REQUIRED
    finally:
        strict_transport.close()

    # Verify httpcore timeout maps to public httpx.ReadTimeout
    class _TimeoutBackend(httpcore.NetworkBackend):
        def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            raise httpcore.ReadTimeout("simulated read timeout")

        def connect_unix_socket(self, path, timeout=None, socket_options=None):
            raise AssertionError("unreachable")

        def sleep(self, seconds):
            return None

    monkeypatch.setattr(socket, "getaddrinfo", _fake_addrinfo(["93.184.216.34"]))
    with st.create_pinned_client(backend=_TimeoutBackend()) as client:
        with pytest.raises(httpx.ReadTimeout):
            client.get("https://api.example.com/test")
