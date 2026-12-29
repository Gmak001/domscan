"""HttpClient implementation with SSRF, redirect and size protections.

Every hop: the URL is parsed and validated, the host is resolved, the
addresses are filtered by :class:`AddressPolicy`, and the socket is opened to
a validated IP while SNI and the Host header keep the hostname. TLS is always
verified.
"""

from __future__ import annotations

import http.client
import io
import logging
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from domscan.__about__ import __version__
from domscan.adapters.netguard import AddressPolicy, resolve_allowed
from domscan.domain.errors import (
    InvalidTargetError,
    NetworkError,
    TooManyRedirectsError,
)
from domscan.domain.target import is_ip_address, parse_target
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


def _remaining(deadline: float, timeout: float) -> float:
    """Per-operation timeout: ``timeout``, cut to the time left before ``deadline``."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise socket.timeout("deadline exceeded")
    return min(timeout, left)


class _DeadlineSocket:
    """Socket wrapper that re-arms the timeout before every send and receive.

    A plain socket timeout applies to each call separately, so a peer that sends
    one byte at a time never triggers it. Capping each call at the time left
    before the request's deadline bounds the whole exchange, status line and
    headers included. Like :meth:`socket.socket.makefile`, open readers keep the
    socket open after :meth:`close` until they are closed too.
    """

    def __init__(self, sock: socket.socket, deadline: float, timeout: float) -> None:
        self._sock = sock
        self._deadline = deadline
        self._timeout = timeout
        self._readers = 0
        self._closed = False

    def _arm(self) -> None:
        self._sock.settimeout(_remaining(self._deadline, self._timeout))

    def sendall(self, data: Any, flags: int = 0) -> None:
        self._arm()
        self._sock.sendall(data, flags)

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        self._arm()
        return self._sock.recv_into(buffer, nbytes, flags)

    def makefile(self, mode: str = "rb", *args: Any, **kwargs: Any) -> io.BufferedReader:
        if mode != "rb":
            raise ValueError(f"unsupported mode {mode!r}")
        self._readers += 1
        return io.BufferedReader(_DeadlineReader(self))

    def release(self) -> None:
        """Called by a reader when it closes."""
        self._readers -= 1
        if self._closed and self._readers <= 0:
            self._sock.close()

    def close(self) -> None:
        self._closed = True
        if self._readers <= 0:
            self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class _DeadlineReader(io.RawIOBase):
    def __init__(self, sock: _DeadlineSocket) -> None:
        self._sock = sock

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        return self._sock.recv_into(buffer)

    def close(self) -> None:
        if not self.closed:
            super().close()
            self._sock.release()


class _PinnedConnection(http.client.HTTPConnection):
    """HTTP(S) connection to a fixed IP; Host header and SNI use ``host``.

    Every socket operation, including the TLS handshake, is bounded by ``deadline``.
    """

    def __init__(
        self,
        host: str,
        address: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext | None,
        *,
        deadline: float,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._address = address
        self._tls = context
        self._op_timeout = timeout
        self._deadline = deadline
        if context is not None:
            self.default_port = 443

    def connect(self) -> None:
        timeout = _remaining(self._deadline, self._op_timeout)
        sock = socket.create_connection((self._address, self.port), timeout)
        if self._tls is not None:
            sock.settimeout(_remaining(self._deadline, self._op_timeout))
            sock = self._tls.wrap_socket(sock, server_hostname=self.host)
        self.sock = _DeadlineSocket(sock, self._deadline, self._op_timeout)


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
        if not is_ip_address(host):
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
        conn = _PinnedConnection(
            url.host, address, url.port, self._timeout, context, deadline=deadline
        )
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
    """Read at most ``limit`` bytes; stop early (truncated) when the deadline passes.

    ``read1`` returns what one socket read delivers instead of waiting for the
    full count, so bytes already received are kept when the deadline hits.
    """
    if limit == 0:
        return b"", True
    chunks: list[bytes] = []
    size = 0
    while size <= limit:
        if time.monotonic() > deadline:
            return b"".join(chunks)[:limit], True
        try:
            chunk = response.read1(min(_CHUNK, limit + 1 - size))
        except socket.timeout:
            if time.monotonic() < deadline:
                raise
            return b"".join(chunks)[:limit], True
        if not chunk:
            return b"".join(chunks), False
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)[:limit], True


def _reason(exc: BaseException | None) -> str:
    if exc is None:
        return "no usable address"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return exc.verify_message or "certificate verification failed"
    if isinstance(exc, socket.timeout):
        return "timed out"
    text = str(exc) or exc.__class__.__name__
    return text[:200]
