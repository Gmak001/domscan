from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from domscan.adapters import DnspythonResolver, SocketTlsInspector, SystemClock
from domscan.adapters.dns_dnspython import format_rdata
from domscan.adapters.x509 import parse_certificate
from domscan.domain import DnsLookupError, NetworkError
from tests.fakes import FakeResolver
from tests.local_server import LOOPBACK, LoopbackOnlyPolicy, serve

DATA = Path(__file__).parent / "data"


def test_parse_certificate_fixture() -> None:
    cert = parse_certificate((DATA / "cert_example.der").read_bytes())
    assert cert.subject_cn == "example.com"
    assert cert.issuer_cn == "example.com"
    assert cert.dns_names == ("example.com", "*.example.com")
    assert cert.not_before == datetime(2025, 1, 1, tzinfo=timezone.utc)
    assert cert.not_after == datetime(2027, 1, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("blob", [b"", b"\x30\x00", b"\x30\x03\x02\x01\x01", b"garbage"])
def test_parse_certificate_rejects_garbage(blob: bytes) -> None:
    with pytest.raises(ValueError):
        parse_certificate(blob)


def test_parse_certificate_truncated() -> None:
    data = (DATA / "cert_example.der").read_bytes()
    with pytest.raises(ValueError):
        parse_certificate(data[: len(data) // 2])


def test_system_clock_is_aware() -> None:
    assert SystemClock().now().tzinfo is not None


def _rdata(rtype: str, text: str) -> dns.rdata.Rdata:
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), text)


@pytest.mark.parametrize(
    ("rtype", "text", "expected"),
    [
        ("TXT", '"v=spf1 " "include:a.test -all"', "v=spf1 include:a.test -all"),
        ("MX", "10 mail.example.com.", "10 mail.example.com"),
        ("MX", "0 .", "0 ."),
        ("CNAME", "target.example.net.", "target.example.net"),
        ("CAA", '0 issue "letsencrypt.org"', '0 issue "letsencrypt.org"'),
        ("A", "192.0.2.1", "192.0.2.1"),
    ],
)
def test_format_rdata(rtype: str, text: str, expected: str) -> None:
    assert format_rdata(_rdata(rtype, text)) == expected


class _StubResolver(dns.resolver.Resolver):
    def __init__(self, error: Exception) -> None:
        super().__init__(configure=False)
        self.nameservers = ["192.0.2.53"]
        self._error = error

    def resolve(self, *args: object, **kwargs: object) -> dns.resolver.Answer:
        raise self._error


@pytest.mark.parametrize(("timeout", "per_server"), [(10.0, 2.0), (1.0, 1.0)])
def test_dnspython_per_server_timeout_is_capped(timeout: float, per_server: float) -> None:
    stub = _StubResolver(dns.exception.Timeout())  # type: ignore[no-untyped-call]
    DnspythonResolver(timeout=timeout, resolver=stub)
    assert stub.timeout == per_server
    assert stub.lifetime == timeout * 2


def test_dnspython_nxdomain() -> None:
    error = dns.resolver.NXDOMAIN()  # type: ignore[no-untyped-call]
    answer = DnspythonResolver(resolver=_StubResolver(error)).resolve("x.test", "TXT")
    assert answer.status == "nxdomain"
    assert not answer.exists


@pytest.mark.parametrize(
    "error",
    [dns.resolver.NoNameservers(), dns.exception.Timeout(), dns.resolver.YXDOMAIN()],  # type: ignore[no-untyped-call]
)
def test_dnspython_failures_raise(error: Exception) -> None:
    with pytest.raises(DnsLookupError):
        DnspythonResolver(resolver=_StubResolver(error)).resolve("x.test", "TXT")


# ------------------------------------------------------------------ TLS inspector


def _inspector() -> SocketTlsInspector:
    dns_fake = FakeResolver().add("site.test", "A", LOOPBACK)
    return SocketTlsInspector(dns_fake, LoopbackOnlyPolicy(), timeout=5)


def test_inspect_self_signed_server() -> None:
    with serve(tls=True) as port:
        probe = _inspector().inspect("site.test", port)
    assert not probe.chain_verified
    assert probe.verify_error
    assert probe.certificate is not None
    assert probe.certificate.dns_names == ("site.test",)
    assert probe.protocol in ("TLSv1.2", "TLSv1.3")


def test_legacy_protocols_against_modern_server() -> None:
    with serve(tls=True) as port:
        support = _inspector().legacy_protocols("site.test", port)
    assert set(support) == {"TLSv1.0", "TLSv1.1"}
    assert all(v in ("rejected", "untestable") for v in support.values())


def test_inspect_connection_refused() -> None:
    with serve(tls=True) as port:
        pass
    with pytest.raises(NetworkError):
        _inspector().inspect("site.test", port)


def test_inspect_plain_http_server_is_network_error() -> None:
    with serve(tls=False) as port, pytest.raises(NetworkError):
        _inspector().inspect("site.test", port)


def test_inspector_falls_back_to_next_address() -> None:
    dns_fake = FakeResolver().add("site.test", "A", "127.0.0.2", LOOPBACK)
    inspector = SocketTlsInspector(dns_fake, LoopbackOnlyPolicy(), timeout=5)
    with serve(tls=True) as port:
        probe = inspector.inspect("site.test", port)
    assert probe.certificate is not None


def test_inspector_reports_every_failed_address() -> None:
    dns_fake = FakeResolver().add("site.test", "A", "127.0.0.2", "127.0.0.3")
    inspector = SocketTlsInspector(dns_fake, LoopbackOnlyPolicy(), timeout=2)
    with serve(tls=True) as port, pytest.raises(NetworkError, match=r"127\.0\.0\.2.*127\.0\.0\.3"):
        inspector.inspect("site.test", port)
