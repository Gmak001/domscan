from __future__ import annotations

import pytest

from domscan.checks.headers import (
    MAX_COOKIES,
    ContentTypeOptionsCheck,
    CookieFlagsCheck,
    CspCheck,
    FrameOptionsCheck,
    HomepageStatusCheck,
    HstsCheck,
    PermissionsPolicyCheck,
    ReferrerPolicyCheck,
    VersionLeakCheck,
    parse_set_cookie,
)
from domscan.domain import NetworkError, Severity
from domscan.ports import HttpResponse
from tests.checks.helpers import severities, titles, worst
from tests.fakes import FakeHttp, make_ctx


def _resp(*headers: tuple[str, str], url: str = "https://example.com/") -> HttpResponse:
    return HttpResponse(url, 200, tuple(headers))


# ------------------------------------------------------------------ HSTS


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("max-age=31536000; includeSubDomains; preload", [Severity.PASS]),
        ('max-age="31536000"; includesubdomains', [Severity.PASS]),
        ("max-age=3600; includeSubDomains", [Severity.WARN]),
        ("max-age=31536000", [Severity.WARN]),
        ("max-age=600", [Severity.WARN, Severity.WARN]),
        ("max-age=0", [Severity.FAIL]),
        ("includeSubDomains", [Severity.FAIL]),
        ("max-age=abc", [Severity.FAIL]),
    ],
)
def test_hsts_values(value: str, expected: list[Severity]) -> None:
    findings = HstsCheck().evaluate(_resp(("Strict-Transport-Security", value)))
    assert severities(findings) == expected


def test_hsts_missing() -> None:
    assert severities(HstsCheck().evaluate(_resp())) == [Severity.FAIL]


def test_hsts_final_url_not_https() -> None:
    findings = HstsCheck().evaluate(_resp(url="http://example.com/"))
    assert "did not end on HTTPS" in findings[0].title


def test_header_checks_use_shared_homepage_fetch() -> None:
    http = FakeHttp().add(
        "https://example.com/",
        headers=[("strict-transport-security", "max-age=31536000; includeSubDomains")],
    )
    ctx = make_ctx(http=http)
    assert severities(HstsCheck().run(ctx)) == [Severity.PASS]
    CspCheck().run(ctx)
    assert http.requested == ["https://example.com/"]


def test_homepage_failure_propagates_to_runner() -> None:
    http = FakeHttp()
    http.errors["https://example.com/"] = NetworkError("refused")
    with pytest.raises(NetworkError):
        HstsCheck().run(make_ctx(http=http))


# ------------------------------------------------------------------ CSP


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ("default-src 'self'; object-src 'none'", Severity.PASS),
        ("script-src 'self' 'nonce-abc' 'unsafe-inline'", Severity.PASS),
        ("script-src 'self' 'unsafe-inline'", Severity.WARN),
        ("default-src 'self' 'unsafe-eval'", Severity.WARN),
        ("script-src *", Severity.WARN),
        ("img-src 'self'", Severity.WARN),
    ],
)
def test_csp(policy: str, expected: Severity) -> None:
    findings = CspCheck().evaluate(_resp(("Content-Security-Policy", policy)))
    assert worst(findings) is expected


def test_csp_missing_and_report_only() -> None:
    assert "missing" in CspCheck().evaluate(_resp())[0].title
    report_only = _resp(("Content-Security-Policy-Report-Only", "default-src 'self'"))
    assert "report-only" in CspCheck().evaluate(report_only)[0].title


# ------------------------------------------------------------------ simple headers


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ((("X-Content-Type-Options", "nosniff"),), Severity.PASS),
        ((("X-Content-Type-Options", "sniff"),), Severity.WARN),
        ((), Severity.WARN),
    ],
)
def test_content_type_options(headers: tuple[tuple[str, str], ...], expected: Severity) -> None:
    assert ContentTypeOptionsCheck().evaluate(_resp(*headers))[0].severity is expected


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ((("Content-Security-Policy", "frame-ancestors 'self'"),), Severity.PASS),
        ((("Content-Security-Policy", "frame-ancestors *"),), Severity.WARN),
        ((("X-Frame-Options", "deny"),), Severity.PASS),
        ((("X-Frame-Options", "ALLOW-FROM https://a.test"),), Severity.WARN),
        ((("Content-Security-Policy", "default-src 'self'"),), Severity.WARN),
        ((), Severity.WARN),
    ],
)
def test_framing(headers: tuple[tuple[str, str], ...], expected: Severity) -> None:
    assert FrameOptionsCheck().evaluate(_resp(*headers))[0].severity is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("strict-origin-when-cross-origin", Severity.PASS),
        ("no-referrer", Severity.PASS),
        ("unsafe-url", Severity.FAIL),
        ("no-referrer, unsafe-url", Severity.FAIL),
        ("no-referrer-when-downgrade", Severity.WARN),
        ("origin-when-cross-origin", Severity.WARN),
        (None, Severity.WARN),
    ],
)
def test_referrer_policy(value: str | None, expected: Severity) -> None:
    headers = (("Referrer-Policy", value),) if value is not None else ()
    assert ReferrerPolicyCheck().evaluate(_resp(*headers))[0].severity is expected


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ((("Permissions-Policy", "camera=()"),), Severity.PASS),
        ((("Feature-Policy", "camera 'none'"),), Severity.WARN),
        ((), Severity.WARN),
    ],
)
def test_permissions_policy(headers: tuple[tuple[str, str], ...], expected: Severity) -> None:
    assert PermissionsPolicyCheck().evaluate(_resp(*headers))[0].severity is expected


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ((("Server", "nginx"),), Severity.PASS),
        ((("Server", "cloudflare"),), Severity.PASS),
        ((("Server", "nginx/1.18.0"),), Severity.WARN),
        ((("Server", "Apache/2.4.41 (Ubuntu)"),), Severity.WARN),
        ((("X-Powered-By", "PHP/8.1"),), Severity.WARN),
        ((("X-AspNet-Version", "4.0.30319"),), Severity.WARN),
    ],
)
def test_version_leak(headers: tuple[tuple[str, str], ...], expected: Severity) -> None:
    assert VersionLeakCheck().evaluate(_resp(*headers))[0].severity is expected


def test_referrer_policy_messages_match_behaviour() -> None:
    check = ReferrerPolicyCheck()
    downgrade = check.evaluate(_resp(("Referrer-Policy", "no-referrer-when-downgrade")))[0]
    origin = check.evaluate(_resp(("Referrer-Policy", "origin-when-cross-origin")))[0]
    assert "full URLs" in downgrade.title
    assert "full URL" not in origin.title + origin.detail
    assert "plain HTTP" in origin.title


# ------------------------------------------------------------------ cookies


def test_cookie_flags() -> None:
    response = _resp(
        ("Set-Cookie", "good=1; Secure; HttpOnly; SameSite=Lax; Path=/"),
        ("Set-Cookie", "nohttponly=1; Secure; SameSite=Strict"),
        ("Set-Cookie", "insecure=secretvalue; HttpOnly; SameSite=Lax"),
        ("Set-Cookie", "badnone=1; SameSite=None; HttpOnly"),
    )
    findings = CookieFlagsCheck().evaluate(response)
    assert severities(findings) == [Severity.PASS, Severity.WARN, Severity.FAIL, Severity.FAIL]
    assert "secretvalue" not in titles(findings)
    assert "SameSite=None without Secure" in findings[3].title


def test_no_cookies() -> None:
    assert severities(CookieFlagsCheck().evaluate(_resp())) == [Severity.INFO]


def test_cookie_cap() -> None:
    cookies = [("Set-Cookie", f"c{i}=1; Secure; HttpOnly; SameSite=Lax") for i in range(30)]
    findings = CookieFlagsCheck().evaluate(_resp(*cookies))
    assert len(findings) == MAX_COOKIES + 1


def test_parse_set_cookie() -> None:
    cookie = parse_set_cookie("sid=abc=def; secure; SameSite=STRICT; Max-Age=10")
    assert cookie.name == "sid"
    assert cookie.secure
    assert not cookie.http_only
    assert cookie.same_site == "strict"
    assert "abc" not in repr(cookie)


# ------------------------------------------------------------------ homepage status


@pytest.mark.parametrize("status", [403, 404, 500, 503])
def test_homepage_error_status_is_warned(status: int) -> None:
    response = HttpResponse("https://example.com/", status, ())
    findings = HomepageStatusCheck().evaluate(response)
    assert severities(findings) == [Severity.WARN]
    assert f"HTTP {status}" in findings[0].title
    assert "error or block page" in findings[0].detail


@pytest.mark.parametrize("status", [200, 204])
def test_homepage_success_status_is_info(status: int) -> None:
    findings = HomepageStatusCheck().evaluate(HttpResponse("https://example.com/", status, ()))
    assert severities(findings) == [Severity.INFO]


# ------------------------------------------------------------------ version wording


def test_version_leak_wording_depends_on_version_number() -> None:
    name_only = VersionLeakCheck().evaluate(_resp(("X-Powered-By", "Express")))[0]
    assert name_only.severity is Severity.WARN
    assert "version" not in name_only.title.lower()
    assert "software name" in name_only.title
    versioned = VersionLeakCheck().evaluate(_resp(("X-Powered-By", "PHP/8.1")))[0]
    assert "versions" in versioned.title
