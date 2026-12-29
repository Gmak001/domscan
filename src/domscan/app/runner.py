"""Use case: run the selected checks against one target and build a Report."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass

from domscan.__about__ import __version__
from domscan.adapters import (
    AddressPolicy,
    DnspythonResolver,
    SafeHttpClient,
    SocketTlsInspector,
    SystemClock,
)
from domscan.app.registry import CheckRegistry, default_registry, resolve_groups
from domscan.checks.base import Check, CheckContext, CheckOptions
from domscan.domain.errors import DomainNotFoundError, DomscanError, InvalidTargetError
from domscan.domain.models import CheckResult, Finding, Report, Severity, Target
from domscan.domain.target import parse_selector, parse_subdomain, parse_target
from domscan.ports import Clock, DnsAnswer, DnsResolver, HttpClient, TlsInspector

_log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 10.0
DEFAULT_TOTAL_TIMEOUT = 120.0
DEFAULT_MAX_WORKERS = 8
MAX_SELECTORS = 20


@dataclass(frozen=True)
class ScanOptions:
    """Options for :func:`run_checks`."""

    dkim_selectors: tuple[str, ...] = ()
    subdomains: tuple[str, ...] = ()
    timeout: float = DEFAULT_TIMEOUT
    total_timeout: float = DEFAULT_TOTAL_TIMEOUT
    max_workers: int = DEFAULT_MAX_WORKERS
    allow_private: bool = False


@dataclass(frozen=True)
class Ports:
    """Concrete port implementations injected into the checks."""

    dns: DnsResolver
    http: HttpClient
    tls: TlsInspector
    clock: Clock


class CachingResolver:
    """Memoizes answers and failures of another resolver for one scan."""

    def __init__(self, inner: DnsResolver) -> None:
        self._inner = inner
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, str], DnsAnswer | DomscanError] = {}

    def resolve(self, name: str, rtype: str) -> DnsAnswer:
        """Resolve once per (name, type); later calls reuse the result."""
        key = (name.lower().rstrip("."), rtype.upper())
        with self._lock:
            cached = self._cache.get(key)
        if cached is None:
            try:
                cached = self._inner.resolve(name, rtype)
            except DomscanError as exc:
                cached = exc
            with self._lock:
                self._cache[key] = cached
        if isinstance(cached, DomscanError):
            raise cached
        return cached


def default_ports(options: ScanOptions) -> Ports:
    """Build the standard network adapters."""
    dns = CachingResolver(DnspythonResolver(timeout=options.timeout))
    policy = AddressPolicy(allow_private=options.allow_private)
    return Ports(
        dns=dns,
        http=SafeHttpClient(dns, policy, timeout=options.timeout),
        tls=SocketTlsInspector(dns, policy, timeout=options.timeout),
        clock=SystemClock(),
    )


def run_checks(
    domain: str | Target,
    groups: Iterable[str] | None = None,
    options: ScanOptions | None = None,
    *,
    ports: Ports | None = None,
    registry: CheckRegistry | None = None,
) -> Report:
    """Run passive checks against ``domain`` and return a :class:`Report`.

    Raises :class:`domscan.domain.InvalidTargetError` for invalid input and
    :class:`domscan.domain.DomainNotFoundError` if the target does not exist in
    DNS (NXDOMAIN). Other network failures never raise: they become ERROR
    findings on the affected checks.
    """
    options = options or ScanOptions()
    target = domain if isinstance(domain, Target) else parse_target(domain)
    selected_groups = resolve_groups(groups)
    check_options = _check_options(target, options)
    checks = (registry or default_registry()).select(selected_groups)
    ports = ports or default_ports(options)
    ctx = CheckContext(target, ports.dns, ports.http, ports.tls, ports.clock, check_options)
    _require_existing(ctx.dns, ctx.domain)
    started = ports.clock.now()
    results = _execute(checks, ctx, options)
    return Report(target, started, ports.clock.now(), results, __version__, selected_groups)


def _require_existing(dns: DnsResolver, name: str) -> None:
    """Raise DomainNotFoundError if ``name`` is NXDOMAIN.

    NXDOMAIN on the A query can also mean the name is a CNAME whose target is
    missing, so the name's own CNAME is queried before giving up. A lookup
    that fails (timeout, SERVFAIL) is not proof of absence: the scan goes on.
    """
    try:
        if dns.resolve(name, "A").status != "nxdomain":
            return
        if dns.resolve(name, "CNAME").status != "nxdomain":
            return
    except DomscanError:
        return
    raise DomainNotFoundError(f"{name} does not exist (NXDOMAIN)")


def _check_options(target: Target, options: ScanOptions) -> CheckOptions:
    selectors = tuple(dict.fromkeys(parse_selector(s) for s in options.dkim_selectors))
    if len(selectors) > MAX_SELECTORS:
        raise InvalidTargetError(f"at most {MAX_SELECTORS} DKIM selectors are allowed")
    subdomains = tuple(dict.fromkeys(parse_subdomain(target, s) for s in options.subdomains))
    return CheckOptions(dkim_selectors=selectors, subdomains=subdomains)


def _execute(
    checks: tuple[Check, ...], ctx: CheckContext, options: ScanOptions
) -> tuple[CheckResult, ...]:
    """Run ``checks`` on daemon threads and wait at most ``options.total_timeout``.

    Daemon threads matter: a check stuck in a blocking call must not keep the
    process alive after the scan has returned. Checks not started by the
    deadline are never started.
    """
    results: list[CheckResult | None] = [None] * len(checks)
    lock = threading.Lock()
    stop = threading.Event()
    queue = list(range(len(checks)))

    def worker() -> None:
        while not stop.is_set():
            with lock:
                if not queue:
                    return
                index = queue.pop(0)
            result = run_one(checks[index], ctx)
            with lock:
                results[index] = result

    threads = [
        threading.Thread(target=worker, name=f"domscan-check-{n}", daemon=True)
        for n in range(min(max(1, options.max_workers), len(checks)))
    ]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + options.total_timeout
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    stop.set()
    with lock:
        done = list(results)
    return tuple(
        result if result is not None else _unfinished(check, options.total_timeout)
        for result, check in zip(done, checks)
    )


def _unfinished(check: Check, limit: float) -> CheckResult:
    finding = Finding(
        check.id,
        Severity.ERROR,
        "Check did not finish in time",
        f"The scan's total time limit of {limit:g} s was reached.",
    )
    return CheckResult(check.id, check.group, check.title, (finding,))


def run_one(check: Check, ctx: CheckContext) -> CheckResult:
    """Run a single check, converting any exception into an ERROR finding."""
    start = time.perf_counter()
    try:
        findings = tuple(check.run(ctx))
    except DomscanError as exc:
        _log.debug("check %s failed", check.id, exc_info=True)
        findings = (Finding(check.id, Severity.ERROR, "Check could not complete", str(exc)),)
    except Exception as exc:
        _log.debug("check %s crashed", check.id, exc_info=True)
        findings = (
            Finding(
                check.id,
                Severity.ERROR,
                "Check failed unexpectedly",
                f"{exc.__class__.__name__}: {exc}",
            ),
        )
    if not findings:
        findings = (Finding(check.id, Severity.INFO, "No result"),)
    duration = int((time.perf_counter() - start) * 1000)
    return CheckResult(check.id, check.group, check.title, findings, duration)
