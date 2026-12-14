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
