"""Check implementations. Pure logic over the ports; no adapter imports."""

from domscan.checks.base import BaseCheck, Check, CheckContext, CheckOptions
from domscan.checks.dns import DNS_CHECKS
from domscan.checks.email import EMAIL_CHECKS
from domscan.checks.headers import HEADER_CHECKS
from domscan.checks.tls import TLS_CHECKS
from domscan.checks.web import WEB_CHECKS

ALL_CHECKS: tuple[type[BaseCheck], ...] = (
    EMAIL_CHECKS + HEADER_CHECKS + TLS_CHECKS + DNS_CHECKS + WEB_CHECKS
)

__all__ = ["ALL_CHECKS", "BaseCheck", "Check", "CheckContext", "CheckOptions"]
