"""domscan: passive security configuration checks for a domain."""

from __future__ import annotations

import logging

from domscan.__about__ import __version__
from domscan.domain import Finding, Report, Severity, Target

logging.getLogger(__name__).addHandler(logging.NullHandler())

__all__ = ["Finding", "Report", "Severity", "Target", "__version__"]
