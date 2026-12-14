"""Human-readable text renderer."""

from __future__ import annotations

from domscan.domain.models import ALL_GROUPS, CheckResult, Finding, Report, Severity
from domscan.report.sanitize import sanitize

_COLORS = {
    Severity.INFO: "\x1b[36m",
    Severity.PASS: "\x1b[32m",
    Severity.WARN: "\x1b[33m",
    Severity.FAIL: "\x1b[31m",
    Severity.ERROR: "\x1b[35m",
}
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_RESET = "\x1b[0m"
_GROUP_TITLES = {
    "email": "Email",
    "headers": "HTTP headers",
    "tls": "TLS",
    "dns": "DNS",
    "web": "Well-known files",
}


class TextRenderer:
    """Renders a report as plain text, optionally with ANSI colors."""

    def __init__(self, color: bool = False, quiet: bool = False) -> None:
        self._color = color
        self._quiet = quiet

    def render(self, report: Report) -> str:
        """Return the full text report, ending in a newline."""
        lines = [
            self._style(f"domscan {report.tool_version}: {sanitize(report.target.hostname)}", _BOLD)
        ]
        if report.target.hostname != report.target.ascii_hostname:
            lines.append(f"  ({sanitize(report.target.ascii_hostname)})")
        for group in ALL_GROUPS:
            results = [r for r in report.results if r.group == group]
            body = [line for r in results for line in self._result(r)]
            if body:
                lines += ["", self._style(_GROUP_TITLES[group], _BOLD), *body]
        lines += ["", self._summary(report)]
        return "\n".join(lines) + "\n"

    def _result(self, result: CheckResult) -> list[str]:
        findings = [f for f in result.findings if self._visible(f)]
        return [line for f in findings for line in self._finding(f)]

    def _visible(self, finding: Finding) -> bool:
        return not self._quiet or finding.severity >= Severity.WARN

    def _finding(self, finding: Finding) -> list[str]:
        tag = self._style(f"[{finding.severity.label:<5}]", _COLORS[finding.severity])
        lines = [f"  {tag} {sanitize(finding.title)}"]
        if finding.detail:
            lines.append(f"          {sanitize(finding.detail)}")
        if finding.fix and finding.severity is not Severity.PASS:
            lines.append(f"          {self._style('fix:', _BOLD)} {sanitize(finding.fix)}")
        for item in finding.evidence[:5]:
            lines.append(self._style(f"          > {sanitize(item, 200)}", _DIM))
        return lines

    def _summary(self, report: Report) -> str:
        counts = report.counts()
        parts = [
            self._style(f"{counts[s]} {s.label.lower()}", _COLORS[s])
            for s in (Severity.PASS, Severity.WARN, Severity.FAIL, Severity.ERROR, Severity.INFO)
        ]
        seconds = (report.finished_at - report.started_at).total_seconds()
        return f"Summary: {', '.join(parts)} ({seconds:.1f}s)"

    def _style(self, text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if self._color else text
