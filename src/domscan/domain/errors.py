"""Exception types shared across layers."""

from __future__ import annotations


class DomscanError(Exception):
    """Base class for all errors raised by domscan."""


class InvalidTargetError(DomscanError, ValueError):
    """The input is not an acceptable hostname."""


class DomainNotFoundError(DomscanError):
    """The target name does not exist in DNS (NXDOMAIN)."""


class NetworkError(DomscanError):
    """A network operation failed (timeout, refused, protocol error)."""


class BlockedAddressError(NetworkError):
    """A connection was refused because the address is not public."""


class ResponseTooLargeError(NetworkError):
    """A response exceeded a configured size limit."""


class TooManyRedirectsError(NetworkError):
    """A redirect chain exceeded the configured limit or looped."""


class DnsLookupError(NetworkError):
    """A DNS query failed for a reason other than the name or type not existing."""
