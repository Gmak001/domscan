"""JSON renderer (schema version 1, see ``schema_v1.json``)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from domscan.domain.models import CheckResult, Finding, Report, Severity
from domscan.report.sanitize import sanitize

SCHEMA_VERSION = "1"


def report_to_dict(report: Report) -> dict[str, Any]:
    """Convert a report to plain, sanitized JSON-compatible data."""
    counts = report.counts()
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "domscan", "version": report.tool_version},
        "target": {
            "hostname": sanitize(report.target.hostname),
            "ascii": sanitize(report.target.ascii_hostname),
        },
        "groups": list(report.groups),
        "started_at": _timestamp(report.started_at),
        "finished_at": _timestamp(report.finished_at),
        "summary": {s.label.lower(): counts[s] for s in Severity},
        "worst": report.worst().label,
        "results": [_result(r) for r in report.results],
    }


def render_json(report: Report) -> str:
    """Render a report as indented JSON text ending in a newline."""
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"


def _result(result: CheckResult) -> dict[str, Any]:
    return {
        "check_id": result.check_id,
        "group": result.group,
        "title": result.title,
        "duration_ms": result.duration_ms,
        "findings": [_finding(f) for f in result.findings],
    }


def _finding(finding: Finding) -> dict[str, Any]:
    return {
        "severity": finding.severity.label,
        "title": sanitize(finding.title),
        "detail": sanitize(finding.detail),
        "fix": sanitize(finding.fix) if finding.fix is not None else None,
        "evidence": [sanitize(e) for e in finding.evidence],
    }


def _timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
