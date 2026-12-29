from __future__ import annotations

import pytest

from domscan.checks.base import CheckOptions
from domscan.checks.dns import (
    CaaCheck,
    DanglingCnameCheck,
    DnssecCheck,
    load_fingerprints,
    parent_domains,
    parse_fingerprints,
)
from domscan.domain import Severity
from tests.checks.helpers import severities
from tests.fakes import FakeResolver, make_ctx


def test_caa_present() -> None:
    dns = FakeResolver().add(
        "example.com", "CAA", '0 issue "letsencrypt.org"', '0 iodef "mailto:s@example.com"'
    )
    findings = CaaCheck().run(make_ctx(dns=dns))
    assert severities(findings) == [Severity.PASS]
    assert "letsencrypt.org" in findings[0].title


def test_caa_inherited_from_parent() -> None:
    dns = FakeResolver().add("example.com", "CAA", '0 issue "pki.goog; cansignhttpexchanges=yes"')
    findings = CaaCheck().run(make_ctx("www.example.com", dns=dns))
    assert "inherited from example.com" in findings[0].title
    assert "pki.goog" in findings[0].title


def test_caa_forbids_all_issuance() -> None:
    dns = FakeResolver().add("example.com", "CAA", '0 issue ";"')
    assert "nobody" in CaaCheck().run(make_ctx(dns=dns))[0].title


def test_caa_missing() -> None:
    assert severities(CaaCheck().run(make_ctx())) == [Severity.WARN]


def test_caa_without_issue_tags() -> None:
    dns = FakeResolver().add("example.com", "CAA", '0 iodef "mailto:a@b.c"', "garbage")
    finding = CaaCheck().run(make_ctx(dns=dns))[0]
    assert finding.severity is Severity.WARN
    assert finding.title == "CAA has no issue or issuewild records"


def test_parent_domains() -> None:
    assert parent_domains("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]


def test_dnssec() -> None:
    dns = FakeResolver().add("example.com", "DS", "370 13 2 BE74...")
    assert severities(DnssecCheck().run(make_ctx(dns=dns))) == [Severity.PASS]
    assert severities(DnssecCheck().run(make_ctx())) == [Severity.WARN]


def _subs(*names: str) -> CheckOptions:
    return CheckOptions(subdomains=names)


def test_dangling_without_subdomains_is_info_and_queries_nothing() -> None:
    dns = FakeResolver()
    assert severities(DanglingCnameCheck().run(make_ctx(dns=dns))) == [Severity.INFO]
    assert dns.queries == []


def test_dangling_nxdomain_on_fingerprinted_service() -> None:
    dns = FakeResolver().add("old.example.com", "CNAME", "gone-app.azurewebsites.net")
    findings = DanglingCnameCheck().run(make_ctx(dns=dns, options=_subs("old.example.com")))
    assert severities(findings) == [Severity.FAIL]
    assert "Azure App Service" in findings[0].title


def test_dangling_unknown_service() -> None:
    dns = FakeResolver().add("x.example.com", "CNAME", "missing.example.net")
    findings = DanglingCnameCheck().run(make_ctx(dns=dns, options=_subs("x.example.com")))
    assert severities(findings) == [Severity.FAIL]


def test_resolving_shared_service_is_info() -> None:
    dns = (
        FakeResolver()
        .add("docs.example.com", "CNAME", "org.github.io.")
        .add("org.github.io", "A", "185.199.108.153")
    )
    findings = DanglingCnameCheck().run(make_ctx(dns=dns, options=_subs("docs.example.com")))
    assert severities(findings) == [Severity.INFO]
    assert "GitHub Pages" in findings[0].title


def test_resolving_and_no_cname_pass() -> None:
    dns = (
        FakeResolver()
        .add("a.example.com", "CNAME", "app.azurewebsites.net")
        .add("app.azurewebsites.net", "AAAA", "2001:db8::1")
    )
    findings = DanglingCnameCheck().run(
        make_ctx(dns=dns, options=_subs("a.example.com", "b.example.com"))
    )
    assert severities(findings) == [Severity.PASS, Severity.PASS]


def test_bundled_fingerprints_load() -> None:
    fingerprints = load_fingerprints()
    assert len(fingerprints) > 20
    github = next(f for f in fingerprints if f.service == "GitHub Pages")
    assert github.matches("user.github.io")
    assert github.matches("github.io")
    assert not github.matches("notgithub.io")


@pytest.mark.parametrize("text", ['{"services": [{"service": "x"}]}', '{"services": 5}'])
def test_malformed_fingerprints(text: str) -> None:
    with pytest.raises(ValueError):
        parse_fingerprints(text)


def test_caa_without_issue_or_issuewild_is_warned() -> None:
    dns = FakeResolver().add("example.com", "CAA", '0 iodef "mailto:s@example.com"')
    findings = CaaCheck().run(make_ctx(dns=dns))
    assert severities(findings) == [Severity.WARN]
    assert "issue" in findings[0].title
