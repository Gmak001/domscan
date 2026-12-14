"""Interfaces the checks depend on. Implementations live in ``domscan.adapters``."""

from domscan.ports.clock import Clock
from domscan.ports.dns import DnsAnswer, DnsResolver, DnsStatus
from domscan.ports.http import HttpClient, HttpResponse
from domscan.ports.tls import CertInfo, ProtocolSupport, TlsInspector, TlsProbe

__all__ = [
    "CertInfo",
    "Clock",
    "DnsAnswer",
    "DnsResolver",
    "DnsStatus",
    "HttpClient",
    "HttpResponse",
    "ProtocolSupport",
    "TlsInspector",
    "TlsProbe",
]
