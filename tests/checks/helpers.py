from __future__ import annotations

from domscan.domain import Finding, Severity


def severities(findings: list[Finding]) -> list[Severity]:
    return [f.severity for f in findings]


def worst(findings: list[Finding]) -> Severity:
    return max(f.severity for f in findings)


def titles(findings: list[Finding]) -> str:
    return " | ".join(f.title for f in findings)
