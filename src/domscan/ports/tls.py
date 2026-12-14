"""TLS inspection port."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

ProtocolSupport = Literal["accepted", "rejected", "untestable"]


@dataclass(frozen=True)
class CertInfo:
    """Fields of the leaf certificate relevant to the checks."""

    subject_cn: str | None
    issuer_cn: str | None
    dns_names: tuple[str, ...]
    not_before: datetime
    not_after: datetime


@dataclass(frozen=True)
class TlsProbe:
    """Result of one handshake with the target.

    ``chain_verified`` reflects chain validation against the system trust
    store, without hostname checking; hostname matching is evaluated by the
    checks from ``certificate.dns_names``.
    """

    certificate: CertInfo | None
    chain_verified: bool
    verify_error: str | None = None
    protocol: str | None = None


class TlsInspector(Protocol):
    """Inspects the TLS configuration of a host."""

    def inspect(self, hostname: str, port: int = 443) -> TlsProbe:
        """Handshake with ``hostname`` and report on its certificate."""
        ...

    def legacy_protocols(self, hostname: str, port: int = 443) -> dict[str, ProtocolSupport]:
        """Report whether TLS 1.0 and TLS 1.1 handshakes are accepted.

        Keys are ``"TLSv1.0"`` and ``"TLSv1.1"``.
        """
        ...
