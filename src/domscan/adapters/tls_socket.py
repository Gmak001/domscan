"""TlsInspector implementation using the standard ``ssl`` module.

This is the only place an unverified TLS context is used, and only to read
the certificate of a server whose chain failed verification. No application
data is ever sent or read over it.
"""

from __future__ import annotations

import logging
import socket
import ssl
import warnings

from domscan.adapters.netguard import AddressPolicy, resolve_allowed
from domscan.adapters.x509 import parse_certificate
from domscan.domain.errors import NetworkError
from domscan.ports import CertInfo, DnsResolver, ProtocolSupport, TlsProbe

_log = logging.getLogger(__name__)
_LEGACY_VERSIONS = (("TLSv1.0", "TLSv1"), ("TLSv1.1", "TLSv1_1"))
_NEGOTIATED_NAMES = {"TLSv1": "TLSv1", "TLSv1_1": "TLSv1.1"}
MAX_CONNECT_ATTEMPTS = 3
_LOCAL_UNSUPPORTED_MARKERS = (
    "no protocols available",
    "no ciphers available",
    "unsupported protocol",
)


class SocketTlsInspector:
    """Handshake-only TLS inspector."""

    def __init__(
        self, dns: DnsResolver, policy: AddressPolicy | None = None, timeout: float = 10.0
    ) -> None:
        self._dns = dns
        self._policy = policy or AddressPolicy()
        self._timeout = timeout

    def inspect(self, hostname: str, port: int = 443) -> TlsProbe:
        """Verify the chain (without hostname check) and read the leaf certificate."""
        address = self._reachable_address(hostname, port)
        verifying = ssl.create_default_context()
        verifying.check_hostname = False
        try:
            der_cert, protocol = self._handshake(address, hostname, port, verifying)
            return TlsProbe(self._parse(der_cert), True, None, protocol)
        except ssl.SSLCertVerificationError as exc:
            verify_error = exc.verify_message or str(exc)
        except (OSError, ssl.SSLError) as exc:
            raise NetworkError(f"TLS handshake with {hostname} failed: {exc}") from exc
        try:
            der_cert, protocol = self._handshake(address, hostname, port, _inspection_context())
        except (OSError, ssl.SSLError) as exc:
            raise NetworkError(f"TLS handshake with {hostname} failed: {exc}") from exc
        return TlsProbe(self._parse(der_cert), False, verify_error, protocol)

    def legacy_protocols(self, hostname: str, port: int = 443) -> dict[str, ProtocolSupport]:
        """Attempt one handshake limited to each legacy version."""
        address = self._reachable_address(hostname, port)
        return {
            label: self._probe_version(address, hostname, port, attr)
            for label, attr in _LEGACY_VERSIONS
        }

    def _probe_version(self, address: str, hostname: str, port: int, attr: str) -> ProtocolSupport:
        version = getattr(ssl.TLSVersion, attr, None)
        if version is None:
            return "untestable"
        try:
            context = _inspection_context()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                context.minimum_version = version
                context.maximum_version = version
                context.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            return "untestable"
        try:
            _, negotiated = self._handshake(address, hostname, port, context)
        except ssl.SSLError as exc:
            message = str(exc).lower()
            if any(marker in message for marker in _LOCAL_UNSUPPORTED_MARKERS):
                return "untestable"
            return "rejected"
        except ConnectionError:
            return "rejected"
        except OSError as exc:
            raise NetworkError(f"TLS probe of {hostname} failed: {exc}") from exc
        return "accepted" if negotiated == _NEGOTIATED_NAMES[attr] else "rejected"

    def _reachable_address(self, hostname: str, port: int) -> str:
        """First permitted address that accepts a TCP connection on ``port``."""
        errors: list[str] = []
        for address in resolve_allowed(hostname, self._dns, self._policy)[:MAX_CONNECT_ATTEMPTS]:
            try:
                socket.create_connection((address, port), self._timeout).close()
            except OSError as exc:
                errors.append(f"{address}: {_describe(exc)}")
                continue
            return address
        raise NetworkError(f"cannot connect to {hostname}:{port} ({'; '.join(errors)})")

    def _handshake(
        self, address: str, hostname: str, port: int, context: ssl.SSLContext
    ) -> tuple[bytes, str | None]:
        _log.debug("tls handshake %s (%s):%d", hostname, address, port)
        # Nested rather than parenthesized: the latter needs Python 3.10.
        with socket.create_connection((address, port), self._timeout) as raw:  # noqa: SIM117
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                der_cert = tls.getpeercert(binary_form=True)
                if not der_cert:
                    raise NetworkError("server presented no certificate")
                return der_cert, tls.version()

    @staticmethod
    def _parse(der_cert: bytes) -> CertInfo:
        try:
            return parse_certificate(der_cert)
        except ValueError as exc:
            raise NetworkError(f"could not parse server certificate: {exc}") from exc


def _describe(exc: OSError) -> str:
    if isinstance(exc, socket.timeout):
        return "timed out"
    return exc.strerror or str(exc) or exc.__class__.__name__


def _inspection_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context
