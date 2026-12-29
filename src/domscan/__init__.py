"""domscan: passive security configuration checks for a domain.

Example::

    from domscan import run_checks, ScanOptions

    report = run_checks("example.com", groups=["email"], options=ScanOptions(timeout=5))
    for finding in report.findings:
        print(finding.severity.label, finding.title)
"""

from __future__ import annotations

import logging

from domscan.__about__ import __version__
from domscan.app import Ports, ScanOptions, run_checks
from domscan.domain import (
    CheckResult,
    DomainNotFoundError,
    Finding,
    InvalidTargetError,
    Report,
    Severity,
    Target,
)

logging.getLogger(__name__).addHandler(logging.NullHandler())

__all__ = [
    "CheckResult",
    "DomainNotFoundError",
    "Finding",
    "InvalidTargetError",
    "Ports",
    "Report",
    "ScanOptions",
    "Severity",
    "Target",
    "__version__",
    "run_checks",
]
