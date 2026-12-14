"""Check protocol, execution context and helpers shared by all checks."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Callable, ClassVar, Generic, Protocol, TypeVar

from domscan.domain.models import Finding, Group, Severity, Target
from domscan.ports import Clock, DnsResolver, HttpClient, HttpResponse, TlsInspector, TlsProbe

T = TypeVar("T")


class Lazy(Generic[T]):
    """Thread-safe, compute-once value. A raised exception is cached and re-raised."""

    def __init__(self, factory: Callable[[], T]) -> None:
        self._factory = factory
        self._lock = threading.Lock()
        self._done = False
        self._value: T | None = None
        self._error: BaseException | None = None

    def get(self) -> T:
        """Return the value, computing it on first use."""
        with self._lock:
            if not self._done:
                try:
                    self._value = self._factory()
                except Exception as exc:
                    self._error = exc
                self._done = True
        if self._error is not None:
            raise self._error
        return self._value  # type: ignore[return-value]


@dataclass(frozen=True)
class CheckOptions:
    """User-tunable inputs for checks."""

    dkim_selectors: tuple[str, ...] = ()
    subdomains: tuple[str, ...] = ()


@dataclass(frozen=True)
class CheckContext:
    """Everything a check may use. Network access only through the ports."""

    target: Target
    dns: DnsResolver
    http: HttpClient
    tls: TlsInspector
    clock: Clock
    options: CheckOptions = field(default_factory=CheckOptions)
    homepage: Lazy[HttpResponse] = field(init=False, compare=False, repr=False)
    tls_probe: Lazy[TlsProbe] = field(init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        host = self.target.ascii_hostname
        object.__setattr__(
            self, "homepage", Lazy(lambda: self.http.get(f"https://{host}/", max_body=0))
        )
        object.__setattr__(self, "tls_probe", Lazy(lambda: self.tls.inspect(host)))

    @property
    def domain(self) -> str:
        """The target in IDNA A-label form."""
        return self.target.ascii_hostname


class Check(Protocol):
    """A single passive check."""

    @property
    def id(self) -> str:
        """Stable identifier, ``<group>.<name>``."""
        ...

    @property
    def group(self) -> Group:
        """Group the check belongs to."""
        ...

    @property
    def title(self) -> str:
        """Short human-readable name."""
        ...

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Evaluate the target and return at least one finding."""
        ...


class BaseCheck:
    """Convenience base: holds metadata and builds findings tagged with ``id``."""

    id: ClassVar[str]
    group: ClassVar[Group]
    title: ClassVar[str]

    def run(self, ctx: CheckContext) -> list[Finding]:
        """Evaluate the target. Subclasses override."""
        raise NotImplementedError

    def finding(
        self,
        severity: Severity,
        title: str,
        detail: str = "",
        fix: str | None = None,
        evidence: tuple[str, ...] | list[str] = (),
    ) -> Finding:
        """Create a finding for this check."""
        return Finding(self.id, severity, title, detail, fix, tuple(evidence))

    def passed(self, title: str, detail: str = "", evidence: tuple[str, ...] = ()) -> Finding:
        """Shortcut for a PASS finding."""
        return self.finding(Severity.PASS, title, detail, None, evidence)

    def info(
        self, title: str, detail: str = "", fix: str | None = None, evidence: tuple[str, ...] = ()
    ) -> Finding:
        """Shortcut for an INFO finding."""
        return self.finding(Severity.INFO, title, detail, fix, evidence)

    def warn(
        self, title: str, detail: str = "", fix: str | None = None, evidence: tuple[str, ...] = ()
    ) -> Finding:
        """Shortcut for a WARN finding."""
        return self.finding(Severity.WARN, title, detail, fix, evidence)

    def fail(
        self, title: str, detail: str = "", fix: str | None = None, evidence: tuple[str, ...] = ()
    ) -> Finding:
        """Shortcut for a FAIL finding."""
        return self.finding(Severity.FAIL, title, detail, fix, evidence)


def txt_records_with_prefix(dns: DnsResolver, name: str, prefix: str) -> tuple[str, ...]:
    """TXT records at ``name`` whose first tag equals ``prefix`` (case-insensitive).

    ``prefix`` is the full version tag, e.g. ``"v=spf1"``. The record must be
    exactly that tag or the tag followed by whitespace or ``;``.
    """
    answer = dns.resolve(name, "TXT")
    wanted = prefix.lower()
    matches = []
    for record in answer.records:
        head = record.lstrip()[: len(wanted) + 1].lower()
        if head == wanted or (head.startswith(wanted) and head[-1] in " \t;"):
            matches.append(record.strip())
    return tuple(matches)


def parse_tag_list(record: str) -> dict[str, str]:
    """Parse ``k=v; k2=v2`` tag lists (DMARC, DKIM, TLS-RPT, BIMI, MTA-STS TXT).

    Keys are lowercased; first occurrence wins; empty segments are ignored.
    """
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        if not sep or not key or key in tags:
            continue
        tags[key] = value.strip()
    return tags
