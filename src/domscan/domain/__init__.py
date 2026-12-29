"""Pure domain models and validation."""

from domscan.domain.errors import (
    BlockedAddressError,
    DnsLookupError,
    DomainNotFoundError,
    DomscanError,
    InvalidTargetError,
    NetworkError,
    ResponseTooLargeError,
    TooManyRedirectsError,
)
from domscan.domain.models import (
    ALL_GROUPS,
    CheckResult,
    Finding,
    Group,
    Report,
    Severity,
    Target,
)
from domscan.domain.target import parse_selector, parse_subdomain, parse_target

__all__ = [
    "ALL_GROUPS",
    "BlockedAddressError",
    "CheckResult",
    "DnsLookupError",
    "DomainNotFoundError",
    "DomscanError",
    "Finding",
    "Group",
    "InvalidTargetError",
    "NetworkError",
    "Report",
    "ResponseTooLargeError",
    "Severity",
    "Target",
    "TooManyRedirectsError",
    "parse_selector",
    "parse_subdomain",
    "parse_target",
]
