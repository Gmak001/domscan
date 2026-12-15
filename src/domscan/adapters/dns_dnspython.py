"""DnsResolver implementation backed by dnspython."""

from __future__ import annotations

import logging

import dns.exception
import dns.name
import dns.rdata
import dns.resolver

from domscan.domain.errors import DnsLookupError
from domscan.ports import DnsAnswer

MAX_ANSWERS = 50
MAX_RECORD_LENGTH = 8192
PER_SERVER_TIMEOUT = 2.0

_log = logging.getLogger(__name__)


class DnspythonResolver:
    """Resolves records through the system's configured recursive resolvers."""

    def __init__(self, timeout: float = 5.0, resolver: dns.resolver.Resolver | None = None) -> None:
        self._resolver = resolver or dns.resolver.Resolver()
        # Short per-server wait so one dead nameserver in the system list does not
        # stall every query; ``lifetime`` still bounds the whole lookup.
        self._resolver.timeout = min(timeout, PER_SERVER_TIMEOUT)
        self._resolver.lifetime = timeout * 2

    def resolve(self, name: str, rtype: str) -> DnsAnswer:
        """Query ``rtype`` for ``name``; see :class:`domscan.ports.DnsResolver`."""
        _log.debug("dns query %s %s", name, rtype)
        try:
            qname = dns.name.from_text(name)
            answer = self._resolver.resolve(qname, rtype, search=False, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return DnsAnswer(name, rtype, "nxdomain")
        except dns.resolver.NoNameservers as exc:
            raise DnsLookupError(f"no nameserver answered {rtype} {name}") from exc
        except dns.exception.Timeout as exc:
            raise DnsLookupError(f"timed out resolving {rtype} {name}") from exc
        except dns.exception.DNSException as exc:
            raise DnsLookupError(f"{rtype} {name}: {exc.__class__.__name__}") from exc
        if answer.rrset is None:
            return DnsAnswer(name, rtype, "nodata")
        records = tuple(
            format_rdata(rdata)[:MAX_RECORD_LENGTH] for rdata in list(answer.rrset)[:MAX_ANSWERS]
        )
        return DnsAnswer(name, rtype, "ok", records)


def format_rdata(rdata: dns.rdata.Rdata) -> str:
    """Render one record in the format documented on :class:`DnsAnswer`."""
    rtype = rdata.rdtype.name if hasattr(rdata.rdtype, "name") else str(rdata.rdtype)
    if rtype in ("TXT", "SPF"):
        strings: list[bytes] = list(rdata.strings)  # type: ignore[attr-defined]
        return b"".join(strings).decode("utf-8", errors="replace")
    if rtype == "MX":
        exchange = rdata.exchange.to_text(omit_final_dot=True) or "."  # type: ignore[attr-defined]
        return f"{rdata.preference} {exchange}"  # type: ignore[attr-defined]
    if rtype in ("CNAME", "NS", "PTR"):
        return str(rdata.target.to_text(omit_final_dot=True))  # type: ignore[attr-defined]
    if rtype == "CAA":
        tag = rdata.tag.decode("ascii", errors="replace")  # type: ignore[attr-defined]
        value = rdata.value.decode("utf-8", errors="replace")  # type: ignore[attr-defined]
        return f'{rdata.flags} {tag} "{value}"'  # type: ignore[attr-defined]
    return str(rdata.to_text())
