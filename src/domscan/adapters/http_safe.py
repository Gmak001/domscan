"""HttpClient implementation with SSRF, redirect and size protections.

Every hop: the URL is parsed and validated, the host is resolved, the
addresses are filtered by :class:`AddressPolicy`, and the socket is opened to
a validated IP while SNI and the Host header keep the hostname. TLS is always
verified.
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlsplit

from domscan.__about__ import __version__
from domscan.adapters.netguard import AddressPolicy, resolve_allowed
from domscan.domain.errors import (
    InvalidTargetError,
    NetworkError,
    TooManyRedirectsError,
)
from domscan.domain.target import parse_target
from domscan.ports import DnsResolver, HttpResponse

MAX_BODY_BYTES = 1_048_576
MAX_HEADER_BYTES = 32_768
MAX_REDIRECTS = 5
MAX_CONNECT_ATTEMPTS = 3
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CHUNK = 65_536

_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class _Url:
    scheme: str
    host: str
    port: int
    path: str
    text: str


class _PinnedConnection(http.client.HTTPConnection):
    """HTTP(S) connection to a fixed IP; Host header and SNI use ``host``."""

    def __init__(
        self, host: str, address: str, port: int, timeout: float, context: ssl.SSLContext | None
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._address = address
        self._tls = context
        if context is not None:
            self.default_port = 443

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        if self._tls is not None:
            sock = self._tls.wrap_socket(sock, server_hostname=self.host)
        self.sock = sock


class SafeHttpClient:
    """GET-only HTTP client for untrusted targets."""

    def __init__(
        self,
        dns: DnsResolver,
        policy: AddressPolicy | None = None,
        *,
        timeout: float = 10.0,
        max_body: int = MAX_BODY_BYTES,
        max_header_bytes: int = MAX_HEADER_BYTES,
        max_redirects: int = MAX_REDIRECTS,
        tls_context: Callable[[], ssl.SSLContext] = ssl.create_default_context,
    ) -> None:
        self._dns = dns
        self._policy = policy or AddressPolicy()
        self._timeout = timeout
        self._max_body = max_body
        self._max_header_bytes = max_header_bytes
        self._max_redirects = max_redirects
        self._tls_context = tls_context

    def get(
        self, url: str, *, follow_redirects: bool = True, max_body: int | None = None
    ) -> HttpResponse:
        """Fetch ``url``; see :class:`domscan.ports.HttpClient`."""
        limit = self._max_body if max_body is None else max(0, min(max_body, self._max_body))
        deadline = time.monotonic() + self._timeout * 3
        chain: list[str] = []
        seen: set[str] = set()
        current = url
        for _ in range(self._max_redirects + 1):
            parsed = self._validate(current)
            if parsed.text in seen:
                raise TooManyRedirectsError(f"redirect loop at {parsed.text}")
            seen.add(parsed.text)
            response = self._fetch(parsed, deadline, limit)
            location = response.header("Location")
            if not (follow_redirects and response.status in REDIRECT_STATUSES and location):
                return HttpResponse(
                    parsed.text,
                    response.status,
                    response.headers,
                    response.body,
                    response.truncated,
                    tuple(chain),
                )
            chain.append(parsed.text)
            current = urljoin(parsed.text, location.strip())
        raise TooManyRedirectsError(f"more than {self._max_redirects} redirects from {url}")

    def _validate(self, url: str) -> _Url:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise NetworkError(f"invalid URL {url!r}") from exc
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise NetworkError(f"refusing to follow non-http(s) URL scheme {scheme!r}")
        if parts.username is not None or parts.password is not None:
            raise NetworkError("refusing URL with embedded credentials")
        host = (parts.hostname or "").rstrip(".")
        if not host:
            raise NetworkError(f"URL has no host: {url!r}")
        if not _is_ip(host):
            try:
                host = parse_target(host).ascii_hostname
            except InvalidTargetError as exc:
                raise NetworkError(f"invalid host in URL: {exc}") from exc
        port = port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        netloc = f"[{host}]" if ":" in host else host
        if port not in (80, 443) or (scheme == "http") != (port == 80):
            netloc += f":{port}"
        return _Url(scheme, host, port, path, f"{scheme}://{netloc}{path}")

    def _fetch(self, url: _Url, deadline: float, limit: int) -> HttpResponse:
        addresses = resolve_allowed(url.host, self._dns, self._policy)
        errors: list[str] = []
        first_error: Exception | None = None
        for address in addresses[:MAX_CONNECT_ATTEMPTS]:
            try:
                return self._fetch_from(url, address, deadline, limit)
            except (OSError, http.client.HTTPException) as exc:
                if isinstance(exc, ssl.SSLError):
                    raise NetworkError(f"TLS error for {url.host}: {_reason(exc)}") from exc
                first_error = first_error or exc
                errors.append(f"{address}: {_reason(exc)}")
                _log.debug("connect to %s (%s) failed: %s", url.host, address, exc)
        raise NetworkError(f"could not fetch {url.text} ({'; '.join(errors)})") from first_error

    def _fetch_from(self, url: _Url, address: str, deadline: float, limit: int) -> HttpResponse:
        context = self._tls_context() if url.scheme == "https" else None
        conn = _PinnedConnection(url.host, address, url.port, self._timeout, context)
        try:
            conn.request(
                "GET",
                url.path,
                headers={
                    "User-Agent": f"domscan/{__version__} (passive security check)",
                    "Accept": "*/*",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            headers = tuple(response.getheaders())
            self._check_header_size(headers)
            body, truncated = _read_body(response, deadline, limit)
            return HttpResponse(url.text, response.status, headers, body, truncated)
        finally:
            conn.close()

    def _check_header_size(self, headers: tuple[tuple[str, str], ...]) -> None:
        size = sum(len(k) + len(v) + 4 for k, v in headers)
        if size > self._max_header_bytes:
            raise NetworkError(f"response headers exceed {self._max_header_bytes} bytes")


def _read_body(
    response: http.client.HTTPResponse, deadline: float, limit: int
) -> tuple[bytes, bool]:
    """Read at most ``limit`` bytes; stop early (truncated) when the deadline passes."""
    if limit == 0:
        return b"", True
    chunks: list[bytes] = []
    size = 0
    while size <= limit:
        if time.monotonic() > deadline:
            return b"".join(chunks)[:limit], True
        chunk = response.read(min(_CHUNK, limit + 1 - size))
        if not chunk:
            return b"".join(chunks), False
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)[:limit], True


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _reason(exc: BaseException | None) -> str:
    if exc is None:
        return "no usable address"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return exc.verify_message or "certificate verification failed"
    if isinstance(exc, socket.timeout):
        return "timed out"
    text = str(exc) or exc.__class__.__name__
    return text[:200]
