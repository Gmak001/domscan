from __future__ import annotations

import base64
from pathlib import Path

import pytest

from domscan.checks.base import CheckOptions
from domscan.checks.email import (
    BimiCheck,
    DkimCheck,
    DmarcCheck,
    MtaStsCheck,
    MxCheck,
    ParkedDomainCheck,
    TlsRptCheck,
    mx_matches_pattern,
)
from domscan.domain import NetworkError, Severity
from tests.checks.helpers import severities, titles, worst
from tests.fakes import FakeHttp, FakeResolver, make_ctx

DATA = Path(__file__).parent.parent / "data"
RSA2048 = (DATA / "dkim_rsa2048.b64").read_text().strip()
RSA1024 = (DATA / "dkim_rsa1024.b64").read_text().strip()
DMARC = "_dmarc.example.com"

# ------------------------------------------------------------------ DMARC


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=DMARC1; p=reject; rua=mailto:d@example.com", Severity.PASS),
        ("v=DMARC1; p=quarantine; rua=mailto:d@example.com", Severity.PASS),
        ("v=DMARC1; p=none; rua=mailto:d@example.com", Severity.WARN),
        ("v=DMARC1; rua=mailto:d@example.com", Severity.FAIL),
        ("v=DMARC1; p=bogus", Severity.FAIL),
    ],
)
def test_dmarc_policy(record: str, expected: Severity) -> None:
    findings = DmarcCheck().run(make_ctx(dns=FakeResolver().add(DMARC, "TXT", record)))
    assert findings[0].severity is expected


def test_dmarc_missing() -> None:
    findings = DmarcCheck().run(make_ctx())
    assert severities(findings) == [Severity.FAIL]


def test_dmarc_duplicate() -> None:
    dns = FakeResolver().add(DMARC, "TXT", "v=DMARC1; p=none", "v=DMARC1; p=reject")
    assert severities(DmarcCheck().run(make_ctx(dns=dns))) == [Severity.FAIL]


def test_dmarc_without_rua_and_low_pct() -> None:
    dns = FakeResolver().add(DMARC, "TXT", "v=DMARC1; p=reject; pct=50; sp=none")
    findings = DmarcCheck().run(make_ctx(dns=dns))
    text = titles(findings)
    assert "no rua" in text
    assert "50%" in text
    assert "subdomain policy is none" in text


@pytest.mark.parametrize("pct", ["abc", "150"])
def test_dmarc_invalid_pct(pct: str) -> None:
    dns = FakeResolver().add(DMARC, "TXT", f"v=DMARC1; p=reject; rua=mailto:a@b.c; pct={pct}")
    assert "invalid" in titles(DmarcCheck().run(make_ctx(dns=dns)))


def test_dmarc_pct_100_is_silent() -> None:
    dns = FakeResolver().add(DMARC, "TXT", "v=DMARC1; p=reject; rua=mailto:a@b.c; pct=100")
    assert worst(DmarcCheck().run(make_ctx(dns=dns))) is Severity.PASS


# ------------------------------------------------------------------ DKIM


def _dkim(selector: str, record: str) -> FakeResolver:
    return FakeResolver().add(f"{selector}._domainkey.example.com", "TXT", record)


def test_dkim_strong_rsa_key() -> None:
    findings = DkimCheck().run(make_ctx(dns=_dkim("google", f"v=DKIM1; k=rsa; p={RSA2048}")))
    assert severities(findings) == [Severity.PASS]
    assert "2048" in findings[0].title


def test_dkim_weak_rsa_key() -> None:
    findings = DkimCheck().run(make_ctx(dns=_dkim("selector1", f"v=DKIM1; p={RSA1024}")))
    assert severities(findings) == [Severity.WARN]


def test_dkim_split_key_with_whitespace() -> None:
    split = RSA2048[:100] + " " + RSA2048[100:]
    findings = DkimCheck().run(make_ctx(dns=_dkim("k1", f"v=DKIM1; p={split}")))
    assert severities(findings) == [Severity.PASS]


def test_dkim_not_found_is_info_never_fail() -> None:
    findings = DkimCheck().run(make_ctx())
    assert severities(findings) == [Severity.INFO]
    assert "unknown" in findings[0].title


def test_dkim_user_selector_is_tried_first() -> None:
    dns = _dkim("custom2024", f"p={RSA2048}")
    ctx = make_ctx(dns=dns, options=CheckOptions(dkim_selectors=("Custom2024",)))
    findings = DkimCheck().run(ctx)
    assert "custom2024" in findings[0].title
    assert dns.queries[0][0].startswith("custom2024.")


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=DKIM1; p=", Severity.INFO),
        ("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=", Severity.PASS),
        ("v=DKIM1; k=dsa; p=AAAA", Severity.WARN),
        ("v=DKIM1; p=!!notbase64!!", Severity.FAIL),
        ("v=DKIM1; p=AAAA", Severity.FAIL),
    ],
)
def test_dkim_record_variants(record: str, expected: Severity) -> None:
    assert DkimCheck().run(make_ctx(dns=_dkim("default", record)))[0].severity is expected


def test_dkim_tiny_key_fails() -> None:
    # SPKI wrapping is not needed: a bare PKCS#1 key with a 512-bit modulus
    modulus = b"\x00" + b"\xff" * 64
    body = b"\x02\x41" + modulus + b"\x02\x03\x01\x00\x01"
    key = base64.b64encode(b"\x30" + bytes([len(body)]) + body).decode()
    findings = DkimCheck().run(make_ctx(dns=_dkim("mail", f"p={key}")))
    assert findings[0].severity is Severity.FAIL


def test_dkim_ed25519_spki_under_k_rsa_is_flagged() -> None:
    spki = (DATA / "dkim_ed25519_spki.b64").read_text().strip()
    findings = DkimCheck().run(make_ctx(dns=_dkim("mail", f"k=rsa; p={spki}")))
    assert findings[0].severity is Severity.WARN


def test_dkim_lookup_failures_mentioned() -> None:
    dns = FakeResolver()
    dns.failing.add("google._domainkey.example.com")
    findings = DkimCheck().run(make_ctx(dns=dns))
    assert findings[0].severity is Severity.INFO
    assert "google" in findings[0].detail


# ------------------------------------------------------------------ MX


def test_mx_resolves() -> None:
    dns = (
        FakeResolver()
        .add("example.com", "MX", "10 mx1.example.com", "20 mx2.example.com")
        .add("mx1.example.com", "A", "192.0.2.1")
        .add("mx2.example.com", "AAAA", "2001:db8::1")
    )
    assert severities(MxCheck().run(make_ctx(dns=dns))) == [Severity.PASS, Severity.PASS]


def test_mx_dangling_and_ip_literal() -> None:
    dns = FakeResolver().add("example.com", "MX", "10 gone.example.com", "20 192.0.2.1")
    findings = MxCheck().run(make_ctx(dns=dns))
    assert severities(findings) == [Severity.FAIL, Severity.FAIL]


def test_mx_missing_is_info() -> None:
    assert severities(MxCheck().run(make_ctx())) == [Severity.INFO]


def test_null_mx() -> None:
    dns = FakeResolver().add("example.com", "MX", "0 .")
    assert severities(MxCheck().run(make_ctx(dns=dns))) == [Severity.PASS]


def test_null_mx_mixed_fails() -> None:
    dns = FakeResolver().add("example.com", "MX", "0 .", "10 mx.example.com")
    assert severities(MxCheck().run(make_ctx(dns=dns))) == [Severity.FAIL]


def test_mx_malformed_entries_skipped() -> None:
    dns = FakeResolver().add("example.com", "MX", "garbage")
    assert severities(MxCheck().run(make_ctx(dns=dns))) == [Severity.INFO]


# ------------------------------------------------------------------ MTA-STS

STS_URL = "https://mta-sts.example.com/.well-known/mta-sts.txt"


def _sts(policy: str | None, mx: str = "10 mx1.example.com") -> tuple[FakeResolver, FakeHttp]:
    dns = FakeResolver().add("_mta-sts.example.com", "TXT", "v=STSv1; id=20240101")
    dns.add("example.com", "MX", mx)
    http = FakeHttp()
    if policy is not None:
        http.add(STS_URL, body=policy)
    return dns, http


GOOD_POLICY = "version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: 604800\n"


def test_mta_sts_enforce() -> None:
    dns, http = _sts(GOOD_POLICY)
    assert worst(MtaStsCheck().run(make_ctx(dns=dns, http=http))) is Severity.PASS


def test_mta_sts_not_configured() -> None:
    assert severities(MtaStsCheck().run(make_ctx())) == [Severity.INFO]


def test_mta_sts_testing_and_short_max_age() -> None:
    dns, http = _sts("version: STSv1\nmode: testing\nmx: *.example.com\nmax_age: 60\n")
    findings = MtaStsCheck().run(make_ctx(dns=dns, http=http))
    assert severities(findings) == [Severity.WARN, Severity.WARN]


def test_mta_sts_uncovered_mx() -> None:
    dns, http = _sts(GOOD_POLICY, mx="10 mail.other.net")
    findings = MtaStsCheck().run(make_ctx(dns=dns, http=http))
    assert any(f.severity is Severity.FAIL and "cover" in f.title for f in findings)


def test_mta_sts_policy_unreachable() -> None:
    dns, http = _sts(None)
    findings = MtaStsCheck().run(make_ctx(dns=dns, http=http))
    assert severities(findings) == [Severity.FAIL]
    http.errors[STS_URL] = NetworkError("timeout")
    assert severities(MtaStsCheck().run(make_ctx(dns=dns, http=http))) == [Severity.FAIL]


def test_mta_sts_policy_404() -> None:
    dns, http = _sts(None)
    http.add(STS_URL, status=404)
    assert "HTTP 404" in MtaStsCheck().run(make_ctx(dns=dns, http=http))[0].detail


@pytest.mark.parametrize(
    "policy",
    [
        "mode: enforce\nmx: *.example.com\nmax_age: 604800",
        "version: STSv1\nmode: sometimes\nmx: *.example.com\nmax_age: 604800",
        "version: STSv1\nmode: enforce\nmx: *.example.com\n",
    ],
)
def test_mta_sts_bad_policies(policy: str) -> None:
    dns, http = _sts(policy)
    assert worst(MtaStsCheck().run(make_ctx(dns=dns, http=http))) is Severity.FAIL


@pytest.mark.parametrize(
    ("max_age", "warned"), [("86400", True), ("172800", True), ("604799", True), ("604800", False)]
)
def test_mta_sts_max_age_threshold_is_one_week(max_age: str, warned: bool) -> None:
    dns, http = _sts(f"version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: {max_age}\n")
    findings = MtaStsCheck().run(make_ctx(dns=dns, http=http))
    assert any("max_age" in f.title for f in findings) is warned


def test_mta_sts_mode_none() -> None:
    dns, http = _sts("version: STSv1\nmode: none\nmax_age: 604800")
    assert worst(MtaStsCheck().run(make_ctx(dns=dns, http=http))) is Severity.WARN


def test_mta_sts_txt_problems() -> None:
    dns = FakeResolver().add("_mta-sts.example.com", "TXT", "v=STSv1;")
    assert "id=" in MtaStsCheck().run(make_ctx(dns=dns))[0].title
    dns.add("_mta-sts.example.com", "TXT", "v=STSv1; id=2")
    assert "Multiple" in MtaStsCheck().run(make_ctx(dns=dns))[0].title


@pytest.mark.parametrize(
    ("host", "pattern", "expected"),
    [
        ("mx1.example.com", "*.example.com", True),
        ("a.b.example.com", "*.example.com", False),
        ("example.com", "*.example.com", False),
        ("MX.Example.com.", "mx.example.com", True),
        ("mx.example.net", "mx.example.com", False),
    ],
)
def test_mx_pattern(host: str, pattern: str, expected: bool) -> None:
    assert mx_matches_pattern(host, pattern) is expected


# ------------------------------------------------------------------ TLS-RPT / BIMI


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ([], Severity.INFO),
        (["v=TLSRPTv1; rua=mailto:tls@example.com"], Severity.PASS),
        (["v=TLSRPTv1; rua=https://r.example.com/x,mailto:a@b.c"], Severity.PASS),
        (["v=TLSRPTv1; rua=ftp://x"], Severity.FAIL),
        (["v=TLSRPTv1;"], Severity.FAIL),
        (["v=TLSRPTv1; rua=mailto:a@b.c", "v=TLSRPTv1; rua=mailto:c@d.e"], Severity.FAIL),
    ],
)
def test_tls_rpt(records: list[str], expected: Severity) -> None:
    dns = FakeResolver().add("_smtp._tls.example.com", "TXT", *records)
    assert TlsRptCheck().run(make_ctx(dns=dns))[0].severity is expected


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ([], Severity.INFO),
        (["v=BIMI1; l=https://example.com/logo.svg"], Severity.INFO),
        (["v=BIMI1; l=http://example.com/logo.svg"], Severity.WARN),
    ],
)
def test_bimi(records: list[str], expected: Severity) -> None:
    dns = FakeResolver().add("default._bimi.example.com", "TXT", *records)
    assert BimiCheck().run(make_ctx(dns=dns))[0].severity is expected


# ------------------------------------------------------------------ Parked


def test_parked_locked_down() -> None:
    dns = (
        FakeResolver()
        .add("example.com", "TXT", "v=spf1  -all")
        .add(DMARC, "TXT", "v=DMARC1; p=reject")
    )
    assert severities(ParkedDomainCheck().run(make_ctx(dns=dns))) == [Severity.PASS]


def test_parked_not_locked_down() -> None:
    dns = FakeResolver().add("example.com", "TXT", "v=spf1 ~all").add("example.com", "MX", "0 .")
    findings = ParkedDomainCheck().run(make_ctx(dns=dns))
    assert severities(findings) == [Severity.WARN]
    assert "v=spf1 -all" in (findings[0].fix or "")
    assert "p=reject" in (findings[0].fix or "")


def test_parked_skipped_when_mx_exists() -> None:
    dns = FakeResolver().add("example.com", "MX", "10 mx.example.com")
    assert severities(ParkedDomainCheck().run(make_ctx(dns=dns))) == [Severity.INFO]


# ------------------------------------------------------------------ DMARC inheritance


def test_dmarc_inherits_parent_subdomain_policy() -> None:
    dns = FakeResolver().add(
        DMARC, "TXT", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com"
    )
    findings = DmarcCheck().run(make_ctx("mail.example.com", dns=dns))
    assert findings[0].severity is Severity.PASS
    assert "quarantine" in findings[0].title
    assert "inherited from example.com" in findings[0].title


def test_dmarc_inherits_parent_p_without_sp_and_stops_at_two_labels() -> None:
    dns = FakeResolver().add(DMARC, "TXT", "v=DMARC1; p=none; rua=mailto:d@example.com")
    findings = DmarcCheck().run(make_ctx("a.b.example.com", dns=dns))
    assert findings[0].severity is Severity.WARN
    assert "inherited from example.com" in findings[0].title
    dmarc_queries = [name for name, rtype in dns.queries if name.startswith("_dmarc.")]
    assert dmarc_queries == ["_dmarc.a.b.example.com", "_dmarc.b.example.com", DMARC]


def test_dmarc_missing_everywhere_does_not_query_the_tld() -> None:
    dns = FakeResolver()
    findings = DmarcCheck().run(make_ctx("a.example.com", dns=dns))
    assert titles(findings) == "No DMARC record"
    assert ("_dmarc.com", "TXT") not in dns.queries


def test_dmarc_own_record_wins_over_parent() -> None:
    dns = (
        FakeResolver()
        .add(DMARC, "TXT", "v=DMARC1; p=reject")
        .add("_dmarc.mail.example.com", "TXT", "v=DMARC1; p=none")
    )
    findings = DmarcCheck().run(make_ctx("mail.example.com", dns=dns))
    assert findings[0].severity is Severity.WARN
    assert "inherited" not in findings[0].title


def test_parked_uses_inherited_subdomain_policy() -> None:
    locked = (
        FakeResolver()
        .add("sub.example.com", "TXT", "v=spf1 -all")
        .add(DMARC, "TXT", "v=DMARC1; p=none; sp=reject")
    )
    findings = ParkedDomainCheck().run(make_ctx("sub.example.com", dns=locked))
    assert severities(findings) == [Severity.PASS]
    open_sub = (
        FakeResolver()
        .add("sub.example.com", "TXT", "v=spf1 -all")
        .add(DMARC, "TXT", "v=DMARC1; p=reject; sp=none")
    )
    findings = ParkedDomainCheck().run(make_ctx("sub.example.com", dns=open_sub))
    assert severities(findings) == [Severity.WARN]
