"""Concrete implementations of the ports."""

from domscan.adapters.clock import SystemClock
from domscan.adapters.dns_dnspython import DnspythonResolver
from domscan.adapters.http_safe import SafeHttpClient
from domscan.adapters.netguard import AddressPolicy, is_public_address
from domscan.adapters.tls_socket import SocketTlsInspector

__all__ = [
    "AddressPolicy",
    "DnspythonResolver",
    "SafeHttpClient",
    "SocketTlsInspector",
    "SystemClock",
    "is_public_address",
]
