"""Core result models. Pure data, no I/O."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Literal

Group = Literal["email", "headers", "tls", "dns", "web"]
ALL_GROUPS: tuple[Group, ...] = ("email", "headers", "tls", "dns", "web")


class Severity(IntEnum):
    """Outcome of a single finding, ordered so that higher means worse."""

    INFO = 0
    PASS = 1
    WARN = 2
    FAIL = 3
    ERROR = 4

    @property
    def label(self) -> str:
        """Upper-case name used in text and JSON output."""
        return self.name


@dataclass(frozen=True)
class Target:
    """A validated hostname.

    ``hostname`` is the Unicode form for display, ``ascii_hostname`` the IDNA
    A-label form used for every network operation.
    """

    hostname: str
    ascii_hostname: str


@dataclass(frozen=True)
class Finding:
    """One observation produced by a check."""

    check_id: str
    severity: Severity
    title: str
    detail: str = ""
    fix: str | None = None
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class CheckResult:
    """All findings produced by one check run."""

    check_id: str
    group: Group
    title: str
    findings: tuple[Finding, ...]
    duration_ms: int = 0

    @property
    def worst(self) -> Severity:
        """Highest severity among the findings, INFO if there are none."""
        return max((f.severity for f in self.findings), default=Severity.INFO)


@dataclass(frozen=True)
class Report:
    """Complete result of a scan against one target."""

    target: Target
    started_at: datetime
    finished_at: datetime
    results: tuple[CheckResult, ...]
    tool_version: str
    groups: tuple[Group, ...] = field(default=ALL_GROUPS)

    @property
    def findings(self) -> tuple[Finding, ...]:
        """Every finding across all results, in result order."""
        return tuple(f for r in self.results for f in r.findings)

    def worst(self) -> Severity:
        """Highest severity in the report, INFO if empty."""
        return max((f.severity for f in self.findings), default=Severity.INFO)

    def counts(self) -> dict[Severity, int]:
        """Number of findings per severity; every severity is present as a key."""
        totals = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            totals[finding.severity] += 1
        return totals
