from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import jsonschema

from domscan.app import Ports, run_checks
from domscan.domain import CheckResult, Finding, Report, Severity, Target
from domscan.report import SCHEMA_VERSION, TextRenderer, render_json, report_to_dict
from tests.fakes import FakeHttp, FakeResolver, FakeTls, FixedClock

SCHEMA = json.loads(
    (Path(__file__).parent.parent / "src/domscan/report/schema_v1.json").read_text()
)


def _sample() -> Report:
    now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    findings = (
        Finding("email.spf", Severity.PASS, "ok", evidence=("v=spf1 -all",)),
        Finding("email.spf", Severity.WARN, "soft", "detail", "do this"),
        Finding("email.spf", Severity.INFO, "note", fix="optional tip"),
    )
    results = (
        CheckResult("email.spf", "email", "SPF", findings, 12),
        CheckResult("dns.caa", "dns", "CAA", (Finding("dns.caa", Severity.FAIL, "bad"),), 3),
    )
    return Report(Target("b\u00fccher.example", "xn--bcher-kva.example"), now, now, results, "9.9")


def test_json_matches_schema() -> None:
    data = json.loads(render_json(_sample()))
    jsonschema.validate(data, SCHEMA)
    assert data["schema_version"] == SCHEMA_VERSION
    assert data["summary"] == {"info": 1, "pass": 1, "warn": 1, "fail": 1, "error": 0}
    assert data["worst"] == "FAIL"
    assert data["started_at"] == "2026-01-01T12:00:00Z"


def test_full_fake_run_matches_schema() -> None:
    ports = Ports(FakeResolver(), FakeHttp(), FakeTls(), FixedClock())
    jsonschema.validate(report_to_dict(run_checks("example.com", ports=ports)), SCHEMA)


def test_text_render_plain() -> None:
    text = TextRenderer().render(_sample())
    assert "domscan 9.9: b\u00fccher.example" in text
    assert "(xn--bcher-kva.example)" in text
    assert "[WARN ] soft" in text
    assert "fix: do this" in text
    assert "fix: optional tip" in text
    assert "> v=spf1 -all" in text
    assert "Summary: 1 pass, 1 warn, 1 fail, 0 error, 1 info" in text
    assert text.index("Email") < text.index("DNS")
    assert "\x1b" not in text


def test_text_render_quiet_hides_pass_and_info() -> None:
    text = TextRenderer(quiet=True).render(_sample())
    assert "[PASS" not in text
    assert "[INFO" not in text
    assert "[WARN" in text


def test_text_render_color() -> None:
    assert "\x1b[33m" in TextRenderer(color=True).render(_sample())


def _unreachable_report() -> Report:
    now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

    def result(check_id: str, group: str, title: str, detail: str) -> CheckResult:
        finding = Finding(check_id, Severity.ERROR, "Check could not complete", detail)
        return CheckResult(check_id, group, title, (finding,))  # type: ignore[arg-type]

    results = (
        result("headers.hsts", "headers", "HSTS", "host unreachable"),
        result("headers.csp", "headers", "CSP", "host unreachable"),
        result("headers.xcto", "headers", "X-Content-Type-Options", "timed out"),
        result("tls.cert", "tls", "Certificate", "host unreachable"),
    )
    return Report(Target("example.com", "example.com"), now, now, results, "9.9")


def test_text_render_groups_identical_errors_per_section() -> None:
    text = TextRenderer().render(_unreachable_report())
    headers = text[text.index("HTTP headers") : text.index("TLS")]
    assert headers.count("Check could not complete") == 2
    assert headers.count("host unreachable") == 1
    assert "checks: HSTS, CSP" in headers
    assert "timed out" in headers
    tls = text[text.index("TLS") :]
    assert tls.count("Check could not complete") == 1
    assert "checks:" not in tls
    assert "Summary: 0 pass, 0 warn, 0 fail, 4 error, 0 info" in text


def test_json_keeps_every_error_finding() -> None:
    data = report_to_dict(_unreachable_report())
    assert sum(len(r["findings"]) for r in data["results"]) == 4
