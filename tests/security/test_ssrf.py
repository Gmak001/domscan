"""SSRF protections: address blocklist, redirect revalidation, pinned connections."""

from __future__ import annotations

import pytest

from domscan.adapters.http_safe import SafeHttpClient
from domscan.adapters.netguard import AddressPolicy, is_public_address, resolve_allowed
from domscan.domain import BlockedAddressError, NetworkError, TooManyRedirectsError
from tests.fakes import FakeResolver
from tests.local_server import LOOPBACK, LoopbackOnlyPolicy, serve


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",  # AWS/GCP/Azure metadata
        "100.100.100.200",  # Alibaba metadata
        "100.64.0.1",
        "0.0.0.0",  # noqa: S104
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "198.18.0.1",
        "::1",
        "::",
        "fe80::1",
        "fe80::1%eth0",
        "fc00::1",
        "fd00:ec2::254",  # AWS IPv6 metadata
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",  # NAT64 of 169.254.169.254
        "2002:7f00:1::",  # 6to4 of 127.0.0.1
        "2001:db8::1",
        "::127.0.0.1",
        "not-an-ip",
        "",
    ],
)
def test_blocked_addresses(address: str) -> None:
    assert not is_public_address(address)
    assert not AddressPolicy().permits(address)


@pytest.mark.parametrize(
    "address", ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"]
)
def test_public_addresses(address: str) -> None:
    assert is_public_address(address)


def test_allow_private_permits_internal_but_not_garbage() -> None:
    policy = AddressPolicy(allow_private=True)
    assert policy.permits("10.0.0.1")
    assert policy.permits("::1")
    assert not policy.permits("nope")


def test_resolve_allowed_filters_mixed_answers() -> None:
    dns = FakeResolver().add("mixed.test", "A", "10.0.0.1", "93.184.216.34")
    assert resolve_allowed("mixed.test", dns, AddressPolicy()) == ["93.184.216.34"]


def test_resolve_allowed_blocks_private_only() -> None:
    dns = FakeResolver().add("internal.test", "A", "10.0.0.5").add("internal.test", "AAAA", "::1")
    with pytest.raises(BlockedAddressError, match="--allow-private"):
        resolve_allowed("internal.test", dns, AddressPolicy())


def test_resolve_allowed_no_records() -> None:
    with pytest.raises(NetworkError):
        resolve_allowed("nothing.test", FakeResolver(), AddressPolicy())


def test_literal_metadata_ip_blocked() -> None:
    with pytest.raises(BlockedAddressError):
        resolve_allowed("169.254.169.254", FakeResolver(), AddressPolicy())


# ------------------------------------------------------------------ live loopback server


def _client(port: int) -> tuple[SafeHttpClient, str]:
    dns = FakeResolver().add("site.test", "A", LOOPBACK).add("internal.test", "A", "10.0.0.5")
    client = SafeHttpClient(dns, LoopbackOnlyPolicy(), timeout=5)
    return client, f"http://site.test:{port}"


def test_default_policy_refuses_loopback_target() -> None:
    dns = FakeResolver().add("site.test", "A", LOOPBACK)
    with pytest.raises(BlockedAddressError):
        SafeHttpClient(dns, AddressPolicy()).get("http://site.test/ok")


def test_pinned_connection_keeps_host_header() -> None:
    with serve() as port:
        client, base = _client(port)
        response = client.get(f"{base}/ok")
    assert response.status == 200
    assert response.header("X-Host-Seen") == f"site.test:{port}"
    assert response.text() == "ok"


def test_redirect_to_metadata_ip_refused() -> None:
    with serve() as port:
        client, base = _client(port)
        with pytest.raises(BlockedAddressError):
            client.get(f"{base}/to-metadata")


def test_redirect_to_host_resolving_private_refused() -> None:
    with serve() as port:
        client, base = _client(port)
        with pytest.raises(BlockedAddressError):
            client.get(f"{base}/to-internal")


def test_redirect_to_non_http_scheme_refused() -> None:
    with serve() as port:
        client, base = _client(port)
        with pytest.raises(NetworkError, match="non-http"):
            client.get(f"{base}/to-file")


def test_redirect_with_credentials_refused() -> None:
    with serve() as port:
        client, base = _client(port)
        with pytest.raises(NetworkError, match="credentials"):
            client.get(f"{base}/to-userinfo")


def test_redirect_loop_detected() -> None:
    with serve() as port:
        client, base = _client(port)
        with pytest.raises(TooManyRedirectsError, match="loop"):
            client.get(f"{base}/loop-a")


def test_redirect_limit() -> None:
    with serve() as port:
        client, base = _client(port)
        with pytest.raises(TooManyRedirectsError, match="more than 5"):
            client.get(f"{base}/chain/0")


def test_redirect_followed_and_recorded() -> None:
    with serve() as port:
        client, base = _client(port)
        response = client.get(f"{base}/to-ok")
    assert response.status == 200
    assert response.redirect_chain == (f"{base}/to-ok",)


def test_redirect_not_followed_when_disabled() -> None:
    with serve() as port:
        client, base = _client(port)
        response = client.get(f"{base}/to-metadata", follow_redirects=False)
    assert response.status == 302


@pytest.mark.parametrize(
    "url",
    [
        "ftp://site.test/",
        "http:///nohost",
        "http://site.test:99999/",
        "http://bad_host.test/",
        "http://user@site.test/",
    ],
)
def test_invalid_urls_rejected(url: str) -> None:
    client, _ = _client(1)
    with pytest.raises(NetworkError):
        client.get(url)


def test_http_falls_back_and_reports_errors() -> None:
    dns = FakeResolver().add("site.test", "A", "127.0.0.2", LOOPBACK)
    with serve() as port:
        response = SafeHttpClient(dns, LoopbackOnlyPolicy(), timeout=5).get(
            f"http://site.test:{port}/ok"
        )
        assert response.status == 200
        broken = FakeResolver().add("site.test", "A", "127.0.0.2")
        with pytest.raises(NetworkError, match=r"127\.0\.0\.2"):
            SafeHttpClient(broken, LoopbackOnlyPolicy(), timeout=2).get(
                f"http://site.test:{port}/ok"
            )
