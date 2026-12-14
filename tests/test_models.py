from __future__ import annotations

import dataclasses
from datetime import datetime, timezone

import pytest

from domscan.domain import CheckResult, Finding, Report, Severity, Target


def _report(*severities: Severity) -> Report:
    findings = tuple(Finding("x.y", s, f"t{i}") for i, s in enumerate(severities))
    result = CheckResult("x.y", "email", "X", findings)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return Report(Target("example.com", "example.com"), now, now, (result,), "0.0.0")


def test_severity_order() -> None:
    assert Severity.INFO < Severity.PASS < Severity.WARN < Severity.FAIL < Severity.ERROR
    assert Severity.WARN.label == "WARN"


def test_models_are_frozen() -> None:
    finding = Finding("a.b", Severity.PASS, "ok")
    with pytest.raises(dataclasses.FrozenInstanceError):
        finding.title = "changed"  # type: ignore[misc]


def test_report_worst_and_counts() -> None:
    report = _report(Severity.PASS, Severity.WARN, Severity.WARN, Severity.INFO)
    assert report.worst() is Severity.WARN
    counts = report.counts()
    assert counts[Severity.WARN] == 2
    assert counts[Severity.FAIL] == 0
    assert set(counts) == set(Severity)


def test_empty_report_worst_is_info() -> None:
    assert _report().worst() is Severity.INFO
    assert _report().results[0].worst is Severity.INFO


def test_check_result_worst() -> None:
    assert _report(Severity.FAIL, Severity.PASS).results[0].worst is Severity.FAIL
