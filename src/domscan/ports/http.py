"""HTTP client port."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class HttpResponse:
    """Final response of a GET request, after any redirects."""

    url: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes = b""
    truncated: bool = False
    redirect_chain: tuple[str, ...] = ()

    def header(self, name: str) -> str | None:
        """First value of header ``name`` (case-insensitive), or None."""
        wanted = name.lower()
        for key, value in self.headers:
            if key.lower() == wanted:
                return value
        return None

    def header_all(self, name: str) -> tuple[str, ...]:
        """Every value of header ``name`` in received order."""
        wanted = name.lower()
        return tuple(value for key, value in self.headers if key.lower() == wanted)

    def text(self) -> str:
        """Body decoded as UTF-8 with replacement of invalid bytes."""
        return self.body.decode("utf-8", errors="replace")


class HttpClient(Protocol):
    """Performs safe HTTP(S) GET requests.

    Implementations must verify TLS, refuse non-public addresses, cap body and
    header sizes, and raise :class:`domscan.domain.NetworkError` subclasses on
    failure.
    """

    def get(
        self, url: str, *, follow_redirects: bool = True, max_body: int | None = None
    ) -> HttpResponse:
        """Fetch ``url`` with GET.

        ``max_body`` lowers the client's body limit for this request; 0 reads
        headers only.
        """
        ...
