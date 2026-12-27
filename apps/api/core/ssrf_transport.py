import ipaddress
import socket
import typing
from typing import Iterable, List, Optional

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


def resolve_and_validate_ips(host: str, port: int) -> List[str]:
    """Resolve hostname once and verify EVERY returned IP is a permitted public address.

    Rejects:
      - Blocked/local/metadata hostnames
      - DNS failures (NXDOMAIN / empty answers)
      - Mixed public + private DNS answer sets
      - Loopback, private, link-local, multicast, reserved, unspecified, CGNAT,
        and IPv4-mapped IPv6 addresses
    """
    norm_host = _normalize_host(host)
    if (
        not norm_host
        or norm_host in _BLOCKED_HOSTNAMES
        or norm_host.endswith(".local")
        or norm_host.endswith(".internal")
    ):
        raise AppError(400, "ssrf_blocked", "Loopback, local, or metadata hostnames are not permitted.")

    # Direct IP literal (IPv4 or IPv6): validate without DNS lookup
    try:
        clean_ip = norm_host.split("%", 1)[0]
        ipaddress.ip_address(clean_ip)
    except ValueError:
        pass
    else:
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
        _assert_public_ip(raw_ip)
        clean = raw_ip.split("%", 1)[0]
        if clean not in seen:
            seen.add(clean)
            validated.append(clean)

    return validated


class PinnedSSRFNetworkBackend(httpcore.NetworkBackend):
    """httpcore NetworkBackend that pins outbound TCP sockets to validated public IPs.

    Because connect_tcp receives a numeric IP literal after validation, the OS socket
    layer never performs a second DNS resolution — eliminating DNS rebinding (TOCTOU).
    Meanwhile httpcore retains the original hostname for TLS SNI, certificate hostname
    verification, and the HTTP Host header.
    """

    def __init__(self, inner: Optional[httpcore.NetworkBackend] = None) -> None:
        self._inner: httpcore.NetworkBackend = inner if inner is not None else httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Iterable[typing.Any]] = None,
    ) -> httpcore.NetworkStream:
        validated_ips = resolve_and_validate_ips(host, port)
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


def create_pinned_transport(
    backend: Optional[httpcore.NetworkBackend] = None,
) -> httpx.HTTPTransport:
    """Create an httpx.HTTPTransport with TLS verification enabled and socket-level DNS pinning."""
    transport = httpx.HTTPTransport(verify=True, trust_env=False, retries=0)
    transport._pool._network_backend = PinnedSSRFNetworkBackend(backend)  # type: ignore[attr-defined]
    return transport


def create_pinned_client(
    timeout: Optional[httpx.Timeout] = None,
    backend: Optional[httpcore.NetworkBackend] = None,
) -> httpx.Client:
    """Create an httpx.Client that pins sockets to validated public IPs and blocks redirects."""
    return httpx.Client(
        transport=create_pinned_transport(backend=backend),
        timeout=timeout if timeout is not None else httpx.Timeout(20.0, connect=5.0),
        follow_redirects=False,
        trust_env=False,
    )
