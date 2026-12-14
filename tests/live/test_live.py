"""Live checks against example.com, the IANA documentation domain.

Deselected by default; run with ``pytest -m network``.
"""

from __future__ import annotations

import pytest

from domscan import ScanOptions, Severity, run_checks

pytestmark = pytest.mark.network


def test_example_com_email_records() -> None:
    report = run_checks("example.com", ["email"], ScanOptions(timeout=8))
    by_id = {r.check_id: r for r in report.results}
    assert by_id["email.spf"].findings[0].severity is Severity.PASS
    assert by_id["email.mx"].findings[0].title.startswith("Null MX")


def test_example_com_dnssec() -> None:
    report = run_checks("example.com", ["dns"], ScanOptions(timeout=8))
    dnssec = next(r for r in report.results if r.check_id == "dns.dnssec")
    assert dnssec.worst is Severity.PASS


def test_example_com_tls_and_headers() -> None:
    report = run_checks("example.com", ["tls", "headers"], ScanOptions(timeout=10))
    assert Severity.ERROR not in {f.severity for f in report.findings}
    chain = next(r for r in report.results if r.check_id == "tls.chain")
    assert chain.worst is Severity.PASS
