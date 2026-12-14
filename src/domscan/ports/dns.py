"""DNS resolution port."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

DnsStatus = Literal["ok", "nxdomain", "nodata"]


@dataclass(frozen=True)
class DnsAnswer:
    """Records returned for one query, rendered as presentation-format text.

    TXT strings are concatenated, MX is ``"<preference> <exchange>"``, names
    have no trailing dot except the root (``"."``), CAA is
    ``"<flags> <tag> <value>"``.
    """

    name: str
    rtype: str
    status: DnsStatus
    records: tuple[str, ...] = ()

    @property
    def exists(self) -> bool:
        """True when at least one record was returned."""
        return self.status == "ok" and bool(self.records)


class DnsResolver(Protocol):
    """Resolves DNS records.

    Implementations return ``nxdomain``/``nodata`` answers for names or types
    that do not exist and raise :class:`domscan.domain.DnsLookupError` for
    failures such as timeouts or SERVFAIL.
    """

    def resolve(self, name: str, rtype: str) -> DnsAnswer:
        """Query ``rtype`` records for ``name``."""
        ...
