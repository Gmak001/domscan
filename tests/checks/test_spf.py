from __future__ import annotations

import pytest

from domscan.checks.email import SpfCheck
from domscan.checks.spf_parser import is_spf_record, parse_spf
from domscan.domain import Severity
from tests.checks.helpers import severities, titles, worst
from tests.fakes import FakeResolver, make_ctx


def _run(dns: FakeResolver) -> list:  # type: ignore[type-arg]
    return SpfCheck().run(make_ctx(dns=dns))


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 ip4:192.0.2.0/24 -all", Severity.PASS),
        ("v=spf1 ip4:192.0.2.0/24 ~all", Severity.WARN),
        ("v=spf1 ip4:192.0.2.0/24 ?all", Severity.FAIL),
        ("v=spf1 +all", Severity.FAIL),
        ("v=spf1 all", Severity.FAIL),
        ("v=spf1 ip4:192.0.2.1", Severity.FAIL),
    ],
)
def test_all_qualifier(record: str, expected: Severity) -> None:
    findings = _run(FakeResolver().add("example.com", "TXT", record, "google-site-verification=x"))
    assert findings[0].severity is expected
    assert findings[0].evidence == (record,)


def test_missing_spf_fails() -> None:
    findings = _run(FakeResolver().add("example.com", "TXT", "some-other=txt"))
    assert [f.severity for f in findings] == [Severity.FAIL]
    assert "No SPF" in findings[0].title


def test_multiple_spf_records_fail() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 -all", "v=spf1 mx -all")
    findings = _run(dns)
    assert len(findings) == 1
    assert findings[0].severity is Severity.FAIL
    assert len(findings[0].evidence) == 2


def test_lookup_count_through_includes() -> None:
    dns = (
        FakeResolver()
        .add("example.com", "TXT", "v=spf1 include:a.test include:b.test mx -all")
        .add("a.test", "TXT", "v=spf1 include:c.test a -all")
        .add("b.test", "TXT", "v=spf1 ip4:192.0.2.0/24 -all")
        .add("c.test", "TXT", "v=spf1 ip6:2001:db8::/32 -all")
    )
    findings = _run(dns)
    assert "5 of 10" in titles(findings)
    assert worst(findings) is Severity.PASS


def test_lookup_limit_exceeded() -> None:
    dns = FakeResolver().add(
        "example.com", "TXT", "v=spf1 " + " ".join(f"include:i{i}.test" for i in range(6)) + " -all"
    )
    for i in range(6):
        dns.add(f"i{i}.test", "TXT", "v=spf1 a mx -all")
    findings = _run(dns)
    assert any(f.severity is Severity.FAIL and "more than 10" in f.title for f in findings)


def test_include_loop_is_detected_and_terminates() -> None:
    dns = (
        FakeResolver()
        .add("example.com", "TXT", "v=spf1 include:a.test -all")
        .add("a.test", "TXT", "v=spf1 include:b.test -all")
        .add("b.test", "TXT", "v=spf1 include:a.test -all")
    )
    findings = _run(dns)
    assert "loop" in " ".join(f.detail for f in findings)
    assert len(dns.queries) < 10


def test_self_include_loop() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 include:example.com -all")
    findings = _run(dns)
    assert "loop" in " ".join(f.detail for f in findings)


def test_deep_chain_is_bounded() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 include:d0.test -all")
    for i in range(50):
        dns.add(f"d{i}.test", "TXT", f"v=spf1 include:d{i + 1}.test -all")
    _run(dns)
    assert len(dns.queries) <= 20


def test_include_without_spf_is_error() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 include:gone.test -all")
    findings = _run(dns)
    assert any(f.severity is Severity.FAIL and "errors" in f.title for f in findings)


def test_include_lookup_failure_reported() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 include:broken.test -all")
    dns.failing.add("broken.test")
    findings = _run(dns)
    assert "lookup of broken.test failed" in " ".join(f.detail for f in findings)


def test_redirect_uses_target_all() -> None:
    dns = (
        FakeResolver()
        .add("example.com", "TXT", "v=spf1 redirect=_spf.example.net")
        .add("_spf.example.net", "TXT", "v=spf1 ip4:192.0.2.1 ~all")
    )
    findings = _run(dns)
    assert findings[0].severity is Severity.WARN
    assert "1 of 10" in titles(findings)


def test_redirect_with_macro_is_not_followed() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 redirect=%{d}._spf.example.net")
    findings = _run(dns)
    assert findings[0].severity is Severity.FAIL


def test_ptr_is_flagged() -> None:
    findings = _run(FakeResolver().add("example.com", "TXT", "v=spf1 ptr -all"))
    assert any("ptr" in f.title for f in findings)


def test_malformed_terms_reported() -> None:
    findings = _run(FakeResolver().add("example.com", "TXT", "v=spf1 bogus:x include: -all"))
    errors = [f for f in findings if "errors" in f.title]
    assert errors
    assert "bogus" in errors[0].detail


def test_parser_details() -> None:
    record = parse_spf("v=spf1 a/24 mx:mail.test ip4:192.0.2.0/24 exp=explain.test -all")
    assert record.all_qualifier == "-"
    assert record.local_lookups == 2
    assert not record.errors
    dup = parse_spf("v=spf1 redirect=a.test redirect=b.test")
    assert dup.errors
    assert parse_spf("not spf").errors
    assert not parse_spf("v=spf1 all:x").all_qualifier


@pytest.mark.parametrize(
    ("text", "expected"),
    [("v=spf1 -all", True), ("V=SPF1", True), ("v=spf10 -all", False), ("spf1", False)],
)
def test_is_spf_record(text: str, expected: bool) -> None:
    assert is_spf_record(text) is expected


def test_nested_redirects_are_followed() -> None:
    dns = (
        FakeResolver()
        .add("example.com", "TXT", "v=spf1 redirect=_spf.example.com")
        .add("_spf.example.com", "TXT", "v=spf1 redirect=_spf2.example.net")
        .add("_spf2.example.net", "TXT", "v=spf1 ip4:192.0.2.1 -all")
    )
    findings = _run(dns)
    assert findings[0].severity is Severity.PASS
    assert "-all" in findings[0].title


def test_redirect_lookup_failure_is_error_not_missing_all() -> None:
    dns = (
        FakeResolver()
        .add("example.com", "TXT", "v=spf1 redirect=_spf.example.com")
        .add("_spf.example.com", "TXT", "v=spf1 redirect=broken.test")
    )
    dns.failing.add("broken.test")
    findings = _run(dns)
    assert "no all mechanism" not in titles(findings)
    errors = [f for f in findings if f.severity is Severity.ERROR]
    assert len(errors) == 1
    assert "lookup of broken.test failed" in errors[0].detail


def test_include_lookup_failure_is_error() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 include:broken.test -all")
    dns.failing.add("broken.test")
    findings = _run(dns)
    assert Severity.ERROR in severities(findings)
    assert "SPF record has errors" not in titles(findings)


def test_redirect_loop_is_not_reported_as_missing_all() -> None:
    dns = (
        FakeResolver()
        .add("example.com", "TXT", "v=spf1 redirect=a.example.net")
        .add("a.example.net", "TXT", "v=spf1 redirect=example.com")
    )
    findings = _run(dns)
    assert "no all mechanism" not in titles(findings)
    assert "loop" in " ".join(f.title + f.detail for f in findings)


def test_lookup_count_is_not_passed_when_incomplete() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 include:broken.test -all")
    dns.failing.add("broken.test")
    assert "at least 1 of 10" in titles(_run(dns))
