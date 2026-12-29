"""In-memory implementations of the ports for unit tests."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from domscan.checks.base import CheckContext, CheckOptions
from domscan.domain import DnsLookupError, NetworkError, parse_target
from domscan.ports import DnsAnswer, HttpResponse, ProtocolSupport, TlsProbe

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


@dataclass
class FakeResolver:
    """Records keyed by (name, rtype). Names in ``failing`` raise DnsLookupError.
    Names in ``nxdomain`` return NXDOMAIN for every type that has no record, as
    a resolver does for a CNAME whose target is missing."""

    records: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    nxdomain: set[str] = field(default_factory=set)
    failing: set[str] = field(default_factory=set)
    queries: list[tuple[str, str]] = field(default_factory=list)

    def add(self, name: str, rtype: str, *values: str) -> FakeResolver:
        self.records.setdefault((name, rtype.upper()), []).extend(values)
        return self

    def resolve(self, name: str, rtype: str) -> DnsAnswer:
        self.queries.append((name, rtype))
        if name in self.failing:
            raise DnsLookupError(f"SERVFAIL for {name}")
        values = self.records.get((name, rtype.upper()))
        if values:
            return DnsAnswer(name, rtype, "ok", tuple(values))
        if name in self.nxdomain:
            return DnsAnswer(name, rtype, "nxdomain")
        return DnsAnswer(name, rtype, "nodata")


@dataclass
class FakeHttp:
    """Responses keyed by URL. URLs in ``errors`` raise the given exception.
    ``unfollowed`` holds responses returned when ``follow_redirects`` is False,
    before ``errors`` is consulted, to fake a first hop that answers and a later
    hop that fails."""

    responses: dict[str, HttpResponse] = field(default_factory=dict)
    errors: dict[str, Exception] = field(default_factory=dict)
    unfollowed: dict[str, HttpResponse] = field(default_factory=dict)
    requested: list[str] = field(default_factory=list)

    def add(
        self,
        url: str,
        *,
        status: int = 200,
        headers: Iterable[tuple[str, str]] = (),
        body: bytes | str = b"",
        final_url: str | None = None,
        redirect_chain: tuple[str, ...] = (),
    ) -> FakeHttp:
        data = body.encode() if isinstance(body, str) else body
        self.responses[url] = HttpResponse(
            final_url or url, status, tuple(headers), data, False, redirect_chain
        )
        return self

    def get(
        self, url: str, *, follow_redirects: bool = True, max_body: int | None = None
    ) -> HttpResponse:
        self.requested.append(url)
        if not follow_redirects and url in self.unfollowed:
            return self.unfollowed[url]
        if url in self.errors:
            raise self.errors[url]
        if url in self.responses:
            return self.responses[url]
        raise NetworkError(f"connection refused: {url}")


@dataclass
class FakeTls:
    probe: TlsProbe | None = None
    legacy: dict[str, ProtocolSupport] = field(
        default_factory=lambda: {"TLSv1.0": "rejected", "TLSv1.1": "rejected"}
    )
    error: Exception | None = None

    def inspect(self, hostname: str, port: int = 443) -> TlsProbe:
        if self.error is not None:
            raise self.error
        if self.probe is None:
            raise NetworkError("no TLS service")
        return self.probe

    def legacy_protocols(self, hostname: str, port: int = 443) -> dict[str, ProtocolSupport]:
        if self.error is not None:
            raise self.error
        return dict(self.legacy)


@dataclass
class FixedClock:
    current: datetime = NOW

    def now(self) -> datetime:
        return self.current


def make_ctx(
    domain: str = "example.com",
    *,
    dns: FakeResolver | None = None,
    http: FakeHttp | None = None,
    tls: FakeTls | None = None,
    clock: FixedClock | None = None,
    options: CheckOptions | None = None,
) -> CheckContext:
    return CheckContext(
        target=parse_target(domain),
        dns=dns or FakeResolver(),
        http=http or FakeHttp(),
        tls=tls or FakeTls(),
        clock=clock or FixedClock(),
        options=options or CheckOptions(),
    )
