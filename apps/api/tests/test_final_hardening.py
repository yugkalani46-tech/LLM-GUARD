import socket
from unittest.mock import patch

import pytest

from core.errors import AppError
from core.security import _assert_public_ip, validate_external_url


def test_ssrf_allows_public_ipv4_and_blocks_cgnat_mapped_and_invalid_ports():
    # Public IPv4 must be allowed
    _assert_public_ip("8.8.8.8")
    _assert_public_ip("1.1.1.1")

    for bad_ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",  # CGNAT RFC 6598
        "100.127.255.254",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:100.64.0.1",
        "fc00::1",
        "fe80::1",
    ]:
        with pytest.raises(AppError) as exc:
            _assert_public_ip(bad_ip)
        assert exc.value.code == "ssrf_blocked", f"Expected ssrf_blocked for {bad_ip}"

    # Invalid port must raise clean validation error
    with pytest.raises(AppError) as exc:
        validate_external_url("https://api.openai.com:99999/v1")
    assert exc.value.code == "invalid_provider_url"

    # Mixed public + private DNS response must be rejected
    mixed_dns = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
    ]
    with patch("core.security.socket.getaddrinfo", return_value=mixed_dns):
        with pytest.raises(AppError) as exc:
            validate_external_url("https://rebind-mixed.example.com/v1", resolve_dns=True)
        assert exc.value.code == "ssrf_blocked"

    # Unresolvable hostname with resolve_dns=True must fail closed
    with patch("core.security.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
        with pytest.raises(AppError) as exc:
            validate_external_url("https://nonexistent.example.invalid/v1", resolve_dns=True)
        assert exc.value.code == "ssrf_dns_failed"
