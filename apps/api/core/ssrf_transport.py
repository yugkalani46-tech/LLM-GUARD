import ipaddress
import socket
import ssl
import typing
from typing import Iterable, Iterator, List, Optional

import httpcore
import httpx

from core.errors import AppError
from core.security import _assert_public_ip

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "169.254.169.254",
    }
)


def _normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),   # AWS/GCP/Azure IPv4 link-local & IMDS
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud IMDS
    ipaddress.ip_network("64:ff9b::/96"),     # NAT64 well-known prefix (can embed IMDS/loopback)
    ipaddress.ip_network("64:ff9b:1::/48"),   # NAT64 local-use prefix
)


def _assert_not_metadata_ip(raw_ip: str) -> None:
    clean = raw_ip.split("%", 1)[0].strip("[]")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        raise AppError(400, "ssrf_blocked", "Invalid provider IP address.")
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    for net in _METADATA_NETWORKS:
        if addr in net:
            raise AppError(400, "ssrf_blocked", "Cloud metadata endpoints are always blocked.")


def resolve_and_validate_ips(
    host: str,
    port: int,
    *,
    allow_private_exact_host: Optional[str] = None,
) -> List[str]:
    """Resolve hostname once and verify EVERY returned IP is a permitted public address.

    When `allow_private_exact_host` is explicitly supplied by trusted server-side config
    (used ONLY for private self-hosted translation sidecars on Docker/Railway internal
    networks), that single exact hostname may resolve to RFC1918/internal addresses.
    Cloud metadata hosts AND metadata/link-local IP ranges (169.254.0.0/16, fe80::/10,
    fd00:ec2::254, 100.100.100.200) remain ALWAYS blocked — even for trusted hostnames.
    """
    norm_host = _normalize_host(host)
    trusted_private = (
        allow_private_exact_host is not None
        and norm_host == _normalize_host(allow_private_exact_host)
        and norm_host not in {"metadata", "metadata.google.internal", "169.254.169.254", "100.100.100.200"}
    )
    if (
        not norm_host
        or norm_host in {"metadata", "metadata.google.internal", "169.254.169.254", "100.100.100.200"}
        or (
            not trusted_private
            and (
                norm_host in _BLOCKED_HOSTNAMES
                or norm_host.endswith(".local")
                or norm_host.endswith(".internal")
            )
        )
    ):
        raise AppError(400, "ssrf_blocked", "Loopback, local, or metadata hostnames are not permitted.")

    # Direct IP literal (IPv4 or IPv6): validate without DNS lookup
    try:
        clean_ip = norm_host.split("%", 1)[0]
        ipaddress.ip_address(clean_ip)
    except ValueError:
        pass
    else:
        _assert_not_metadata_ip(norm_host)
        if not trusted_private:
            _assert_public_ip(norm_host)
        return [clean_ip]

    try:
        infos = socket.getaddrinfo(norm_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise AppError(400, "ssrf_dns_failed", "Provider hostname DNS resolution failed.") from exc

    if not infos:
        raise AppError(400, "ssrf_dns_failed", "Provider hostname did not resolve to any address.")

    validated: List[str] = []
    seen: set[str] = set()
    for info in infos:
        raw_ip = str(info[4][0])
        _assert_not_metadata_ip(raw_ip)
        if not trusted_private:
            _assert_public_ip(raw_ip)
        clean = raw_ip.split("%", 1)[0]
        if clean not in seen:
            seen.add(clean)
            validated.append(clean)

    return validated


class PinnedSSRFNetworkBackend(httpcore.NetworkBackend):
    """Public httpcore.NetworkBackend that pins outbound TCP sockets to validated public IPs.

    Because connect_tcp receives a numeric IP literal after validation, the OS socket
    layer never performs a second DNS resolution — eliminating DNS rebinding (TOCTOU).
    Meanwhile httpcore retains the original hostname for TLS SNI, certificate hostname
    verification, and the HTTP Host header.
    """

    def __init__(
        self,
        inner: Optional[httpcore.NetworkBackend] = None,
        *,
        allow_private_exact_host: Optional[str] = None,
    ) -> None:
        self._inner: httpcore.NetworkBackend = inner if inner is not None else httpcore.SyncBackend()
        self._allow_private_exact_host = allow_private_exact_host

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Iterable[typing.Any]] = None,
    ) -> httpcore.NetworkStream:
        validated_ips = resolve_and_validate_ips(
            host,
            port,
            allow_private_exact_host=self._allow_private_exact_host,
        )
        last_exc: Optional[Exception] = None
        for pinned_ip in validated_ips:
            try:
                return self._inner.connect_tcp(
                    pinned_ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise AppError(400, "ssrf_dns_failed", "No validated public IP address could be connected.")

    def connect_unix_socket(
        self,
        path: str,
        timeout: Optional[float] = None,
        socket_options: Optional[Iterable[typing.Any]] = None,
    ) -> httpcore.NetworkStream:
        raise AppError(400, "ssrf_blocked", "Unix socket connections are not permitted for external providers.")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class _PinnedResponseStream(httpx.SyncByteStream):
    """Public httpx.SyncByteStream wrapper around an httpcore response stream."""

    def __init__(self, httpcore_stream: typing.Iterable[bytes]) -> None:
        self._stream = httpcore_stream

    def __iter__(self) -> Iterator[bytes]:
        try:
            yield from self._stream
        except httpcore.ReadTimeout as exc:
            raise httpx.ReadTimeout(str(exc)) from exc
        except httpcore.ReadError as exc:
            raise httpx.ReadError(str(exc)) from exc
        except httpcore.RemoteProtocolError as exc:
            raise httpx.RemoteProtocolError(str(exc)) from exc
        except httpcore.NetworkError as exc:
            raise httpx.NetworkError(str(exc)) from exc

    def close(self) -> None:
        close_fn = getattr(self._stream, "close", None)
        if callable(close_fn):
            close_fn()


def _map_httpcore_exception(exc: Exception, request: httpx.Request) -> Optional[httpx.HTTPError]:
    """Translate public httpcore exceptions to public httpx exceptions (preserving AppError)."""
    if isinstance(exc, httpcore.ConnectTimeout):
        return httpx.ConnectTimeout(str(exc), request=request)
    if isinstance(exc, httpcore.ReadTimeout):
        return httpx.ReadTimeout(str(exc), request=request)
    if isinstance(exc, httpcore.WriteTimeout):
        return httpx.WriteTimeout(str(exc), request=request)
    if isinstance(exc, httpcore.PoolTimeout):
        return httpx.PoolTimeout(str(exc), request=request)
    if isinstance(exc, httpcore.ConnectError):
        return httpx.ConnectError(str(exc), request=request)
    if isinstance(exc, httpcore.ReadError):
        return httpx.ReadError(str(exc), request=request)
    if isinstance(exc, httpcore.WriteError):
        return httpx.WriteError(str(exc), request=request)
    if isinstance(exc, httpcore.RemoteProtocolError):
        return httpx.RemoteProtocolError(str(exc), request=request)
    if isinstance(exc, httpcore.UnsupportedProtocol):
        return httpx.UnsupportedProtocol(str(exc), request=request)
    if isinstance(exc, httpcore.NetworkError):
        return httpx.NetworkError(str(exc), request=request)
    if isinstance(exc, httpcore.TimeoutException):
        return httpx.TimeoutException(str(exc), request=request)
    if isinstance(exc, httpcore.ProtocolError):
        return httpx.ProtocolError(str(exc), request=request)
    return None


class PinnedSSRFTransport(httpx.BaseTransport):
    """httpx.BaseTransport built strictly on public httpx and httpcore APIs.

    Passes PinnedSSRFNetworkBackend directly to httpcore.ConnectionPool's public
    `network_backend=` constructor parameter — zero private httpx attributes
    are accessed or mutated.
    """

    def __init__(
        self,
        *,
        backend: Optional[httpcore.NetworkBackend] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        max_connections: int = 100,
        max_keepalive_connections: int = 20,
        keepalive_expiry: float = 5.0,
        allow_private_exact_host: Optional[str] = None,
    ) -> None:
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        # Enforce certificate & hostname verification unconditionally
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        self.pool = httpcore.ConnectionPool(
            ssl_context=ctx,
            max_connections=max_connections,
            max_keepalive_connections=max_keepalive_connections,
            keepalive_expiry=keepalive_expiry,
            retries=0,
            network_backend=PinnedSSRFNetworkBackend(
                backend,
                allow_private_exact_host=allow_private_exact_host,
            ),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_url = httpcore.URL(
            scheme=request.url.raw_scheme,
            host=request.url.raw_host,
            port=request.url.port,
            target=request.url.raw_path,
        )
        core_req = httpcore.Request(
            method=request.method,
            url=core_url,
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            core_resp = self.pool.handle_request(core_req)
        except AppError:
            raise
        except Exception as exc:
            mapped = _map_httpcore_exception(exc, request)
            if mapped is not None:
                raise mapped from exc
            raise

        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_PinnedResponseStream(core_resp.stream),
            extensions=core_resp.extensions,
            request=request,
        )

    def close(self) -> None:
        self.pool.close()


def create_pinned_transport(
    backend: Optional[httpcore.NetworkBackend] = None,
    *,
    allow_private_exact_host: Optional[str] = None,
) -> PinnedSSRFTransport:
    """Create a public-API PinnedSSRFTransport with verified TLS and socket-level DNS pinning."""
    return PinnedSSRFTransport(backend=backend, allow_private_exact_host=allow_private_exact_host)


def create_pinned_client(
    timeout: Optional[httpx.Timeout] = None,
    backend: Optional[httpcore.NetworkBackend] = None,
    *,
    allow_private_exact_host: Optional[str] = None,
) -> httpx.Client:
    """Create an httpx.Client that pins sockets to validated public IPs and blocks redirects."""
    return httpx.Client(
        transport=create_pinned_transport(
            backend=backend,
            allow_private_exact_host=allow_private_exact_host,
        ),
        timeout=timeout if timeout is not None else httpx.Timeout(20.0, connect=5.0),
        follow_redirects=False,
        trust_env=False,
    )
