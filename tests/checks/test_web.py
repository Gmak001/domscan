from __future__ import annotations

import pytest

from domscan.checks.web import RobotsTxtCheck, SecurityTxtCheck, parse_expires, parse_security_txt
from domscan.domain import BlockedAddressError, NetworkError, Severity
from tests.checks.helpers import severities, titles
from tests.fakes import FakeHttp, make_ctx

URL = "https://example.com/.well-known/security.txt"
TEXT = [("Content-Type", "text/plain; charset=utf-8")]


def _run(body: str, status: int = 200, headers: list[tuple[str, str]] = TEXT) -> list:  # type: ignore[type-arg]
    http = FakeHttp().add(URL, status=status, headers=headers, body=body)
    return SecurityTxtCheck().run(make_ctx(http=http))


def test_valid_security_txt() -> None:
    body = "# comment\nContact: mailto:security@example.com\nExpires: 2026-12-31T23:59:59Z\n"
    assert severities(_run(body)) == [Severity.PASS]


def test_signed_security_txt() -> None:
    body = (
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
        "Contact: https://example.com/report\nExpires: 2026-12-31T23:59:59+02:00\n"
        "-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n"
    )
    assert severities(_run(body)) == [Severity.PASS]


def test_expired() -> None:
    findings = _run("Contact: mailto:a@example.com\nExpires: 2020-01-01T00:00:00Z\n")
    assert severities(findings) == [Severity.FAIL]
    assert "expired" in findings[0].title


def test_missing_contact_and_expires() -> None:
    findings = _run("Policy: https://example.com/policy\n")
    assert severities(findings) == [Severity.FAIL, Severity.WARN]


def test_far_future_and_invalid_expires() -> None:
    assert "more than a year" in titles(_run("Contact: x\nExpires: 2030-01-01T00:00:00Z"))
    assert "not a valid" in titles(_run("Contact: x\nExpires: tomorrow"))
    assert "not a valid" in titles(_run("Contact: x\nExpires: 2026-12-01T00:00:00"))


@pytest.mark.parametrize(
    ("status", "headers", "body"),
    [
        (404, TEXT, "not found"),
        (200, [("Content-Type", "text/html")], "Contact: x"),
        (200, [], "<!doctype html><p>soft 404</p>"),
    ],
)
def test_missing_or_soft_404(status: int, headers: list[tuple[str, str]], body: str) -> None:
    findings = _run(body, status, headers)
    assert severities(findings) == [Severity.WARN]
    assert "not found" in findings[0].title


def test_security_txt_network_error() -> None:
    http = FakeHttp()
    http.errors[URL] = NetworkError("timed out")
    findings = SecurityTxtCheck().run(make_ctx(http=http))
    assert "timed out" in findings[0].detail


def test_parse_security_txt_ignores_junk() -> None:
    fields = parse_security_txt("Contact: a\ncontact: b\nnot a field\nBad Name: x\n# Expires: no")
    assert fields == {"contact": ["a", "b"]}


def test_parse_expires() -> None:
    assert parse_expires("2026-01-01T00:00:00.000Z") is not None
    assert parse_expires("garbage") is None


def test_robots() -> None:
    http = FakeHttp().add("https://example.com/robots.txt", headers=TEXT, body="User-agent: *\n")
    assert "present" in RobotsTxtCheck().run(make_ctx(http=http))[0].title
    http404 = FakeHttp().add("https://example.com/robots.txt", status=404)
    assert "not present" in RobotsTxtCheck().run(make_ctx(http=http404))[0].title
    assert "not retrieved" in RobotsTxtCheck().run(make_ctx())[0].title
    assert all(f.severity is Severity.INFO for f in RobotsTxtCheck().run(make_ctx(http=http)))


@pytest.mark.parametrize(
    "error",
    [
        NetworkError("connection refused"),
        BlockedAddressError("192.168.1.1 is not a public address"),
    ],
)
def test_security_txt_unreachable_is_error_not_missing(error: NetworkError) -> None:
    http = FakeHttp()
    http.errors[URL] = error
    findings = SecurityTxtCheck().run(make_ctx(http=http))
    assert severities(findings) == [Severity.ERROR]
    assert findings[0].title == "security.txt could not be retrieved"
    assert str(error) in findings[0].detail
    assert findings[0].fix is None
