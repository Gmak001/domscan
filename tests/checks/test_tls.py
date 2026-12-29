from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from domscan.checks.tls import (
    CertificateExpiryCheck,
    ChainValidityCheck,
    HostnameMatchCheck,
    HttpsRedirectCheck,
    LegacyProtocolCheck,
    hostname_matches,
)
from domscan.domain import NetworkError, Severity, TooManyRedirectsError
from domscan.ports import CertInfo, HttpResponse, TlsProbe
from tests.checks.helpers import severities
from tests.fakes import NOW, FakeHttp, FakeTls, make_ctx


def _cert(days_left: float = 200, names: tuple[str, ...] = ("example.com",)) -> CertInfo:
    return CertInfo(
        "example.com", "Test CA", names, NOW - timedelta(days=60), NOW + timedelta(days=days_left)
    )


def _tls(cert: CertInfo | None = None, verified: bool = True, error: str | None = None) -> FakeTls:
    return FakeTls(TlsProbe(cert if cert is not None else _cert(), verified, error, "TLSv1.3"))


@pytest.mark.parametrize(
    ("days", "expected"),
    [(200, Severity.PASS), (29, Severity.WARN), (0.5, Severity.WARN), (-1, Severity.FAIL)],
)
def test_expiry(days: float, expected: Severity) -> None:
    findings = CertificateExpiryCheck().run(make_ctx(tls=_tls(_cert(days))))
    assert severities(findings) == [expected]


def test_not_yet_valid() -> None:
    cert = CertInfo("x", None, ("example.com",), NOW + timedelta(days=1), NOW + timedelta(days=90))
    assert "not yet valid" in CertificateExpiryCheck().run(make_ctx(tls=_tls(cert)))[0].title


def test_missing_certificate_raises() -> None:
    tls = FakeTls(TlsProbe(None, False))
    with pytest.raises(NetworkError):
        CertificateExpiryCheck().run(make_ctx(tls=tls))


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        (("example.com",), Severity.PASS),
        (("*.example.com", "example.com"), Severity.PASS),
        (("*.example.com",), Severity.FAIL),
        (("other.test",), Severity.FAIL),
        ((), Severity.PASS),  # falls back to subject CN example.com
    ],
)
def test_hostname_match(names: tuple[str, ...], expected: Severity) -> None:
    findings = HostnameMatchCheck().run(make_ctx(tls=_tls(_cert(names=names))))
    assert findings[0].severity is expected


@pytest.mark.parametrize(
    ("host", "pattern", "expected"),
    [
        ("www.example.com", "*.example.com", True),
        ("a.b.example.com", "*.example.com", False),
        ("example.com", "*.example.com", False),
        ("www.example.com", "*.com", False),
        ("Example.COM.", "example.com", True),
        ("example.com", "w*.example.com", False),
    ],
)
def test_hostname_matches(host: str, pattern: str, expected: bool) -> None:
    assert hostname_matches(host, pattern) is expected


def test_chain() -> None:
    assert severities(ChainValidityCheck().run(make_ctx(tls=_tls()))) == [Severity.PASS]
    bad = ChainValidityCheck().run(make_ctx(tls=_tls(verified=False, error="self-signed")))
    assert severities(bad) == [Severity.FAIL]
    assert bad[0].detail == "self-signed"


def test_tls_probe_shared_between_checks() -> None:
    calls = []

    class CountingTls(FakeTls):
        def inspect(self, hostname: str, port: int = 443) -> TlsProbe:
            calls.append(hostname)
            return super().inspect(hostname, port)

    ctx = make_ctx(tls=CountingTls(TlsProbe(_cert(), True)))
    CertificateExpiryCheck().run(ctx)
    HostnameMatchCheck().run(ctx)
    ChainValidityCheck().run(ctx)
    assert calls == ["example.com"]


@pytest.mark.parametrize(
    ("legacy", "expected"),
    [
        ({"TLSv1.0": "rejected", "TLSv1.1": "rejected"}, [Severity.PASS]),
        ({"TLSv1.0": "accepted", "TLSv1.1": "rejected"}, [Severity.FAIL]),
        ({"TLSv1.0": "untestable", "TLSv1.1": "accepted"}, [Severity.FAIL, Severity.INFO]),
        ({"TLSv1.0": "untestable", "TLSv1.1": "untestable"}, [Severity.INFO]),
    ],
)
def test_legacy_protocols(legacy: dict, expected: list[Severity]) -> None:  # type: ignore[type-arg]
    tls = FakeTls(TlsProbe(_cert(), True), legacy=legacy)
    assert severities(LegacyProtocolCheck().run(make_ctx(tls=tls))) == expected


def test_legacy_protocols_skipped_when_tls_broken() -> None:
    with pytest.raises(NetworkError):
        LegacyProtocolCheck().run(make_ctx(tls=FakeTls(legacy={"TLSv1.0": "accepted"})))


def test_https_redirect_pass() -> None:
    http = FakeHttp().add(
        "http://example.com/",
        final_url="https://example.com/",
        redirect_chain=("http://example.com/",),
    )
    assert severities(HttpsRedirectCheck().run(make_ctx(http=http))) == [Severity.PASS]


def test_https_redirect_via_http_hop() -> None:
    http = FakeHttp().add(
        "http://example.com/",
        final_url="https://www.example.com/",
        redirect_chain=("http://example.com/", "http://www.example.com/"),
    )
    assert severities(HttpsRedirectCheck().run(make_ctx(http=http))) == [Severity.WARN]


def test_no_redirect() -> None:
    http = FakeHttp().add("http://example.com/")
    assert severities(HttpsRedirectCheck().run(make_ctx(http=http))) == [Severity.FAIL]


def test_http_not_served() -> None:
    assert severities(HttpsRedirectCheck().run(make_ctx())) == [Severity.INFO]


def test_aware_datetimes_used() -> None:
    assert _cert().not_after.tzinfo is timezone.utc
    assert isinstance(NOW, datetime)


@pytest.mark.parametrize(
    "error",
    [
        NetworkError("TLS error for example.com: certificate has expired"),
        TooManyRedirectsError("redirect loop at https://example.com/"),
    ],
)
def test_https_redirect_later_hop_failure_is_reported(error: NetworkError) -> None:
    http = FakeHttp()
    http.unfollowed["http://example.com/"] = HttpResponse(
        "http://example.com/", 301, (("Location", "https://example.com/"),)
    )
    http.errors["http://example.com/"] = error
    findings = HttpsRedirectCheck().run(make_ctx(http=http))
    assert severities(findings) == [Severity.WARN]
    assert "not served" not in findings[0].title
    assert "could not be followed" in findings[0].title
    assert str(error) in findings[0].detail
