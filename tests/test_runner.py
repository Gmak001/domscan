from __future__ import annotations

import threading
import time
from typing import ClassVar

import pytest

from domscan.app import CachingResolver, CheckRegistry, Ports, ScanOptions, run_checks, run_one
from domscan.app.registry import default_registry, resolve_groups
from domscan.checks.base import BaseCheck, CheckContext
from domscan.domain import (
    ALL_GROUPS,
    DnsLookupError,
    DomainNotFoundError,
    Finding,
    Group,
    InvalidTargetError,
    NetworkError,
    Severity,
)
from tests.fakes import FakeHttp, FakeResolver, FakeTls, FixedClock, make_ctx


def _ports(dns: FakeResolver | None = None) -> Ports:
    return Ports(dns or FakeResolver(), FakeHttp(), FakeTls(), FixedClock())


class _Static(BaseCheck):
    id = "email.static"
    group: ClassVar[Group] = "email"
    title = "static"

    def run(self, ctx: CheckContext) -> list[Finding]:
        return [self.passed("fine")]


class _Boom(BaseCheck):
    id = "dns.boom"
    group: ClassVar[Group] = "dns"
    title = "boom"

    def run(self, ctx: CheckContext) -> list[Finding]:
        raise RuntimeError("kaboom")


class _NetFail(BaseCheck):
    id = "web.netfail"
    group: ClassVar[Group] = "web"
    title = "netfail"

    def run(self, ctx: CheckContext) -> list[Finding]:
        raise NetworkError("connection refused")


class _Empty(BaseCheck):
    id = "tls.empty"
    group: ClassVar[Group] = "tls"
    title = "empty"

    def run(self, ctx: CheckContext) -> list[Finding]:
        return []


class _Slow(BaseCheck):
    id = "headers.slow"
    group: ClassVar[Group] = "headers"
    title = "slow"

    def __init__(self, release: threading.Event) -> None:
        self._release = release

    def run(self, ctx: CheckContext) -> list[Finding]:
        self._release.wait(5)
        return [self.passed("late")]


def test_full_run_with_fakes_produces_result_per_check() -> None:
    report = run_checks("example.com", ports=_ports())
    assert len(report.results) == len(default_registry().all())
    assert report.groups == ALL_GROUPS
    assert all(r.findings for r in report.results)
    assert report.tool_version


def test_group_selection() -> None:
    report = run_checks("example.com", ["dns"], ports=_ports())
    assert {r.group for r in report.results} == {"dns"}
    assert report.groups == ("dns",)


def test_unknown_group_rejected() -> None:
    with pytest.raises(InvalidTargetError):
        run_checks("example.com", ["bogus"], ports=_ports())


def test_invalid_domain_rejected() -> None:
    with pytest.raises(InvalidTargetError):
        run_checks("https://example.com/", ports=_ports())


def test_errors_are_isolated_per_check() -> None:
    registry = CheckRegistry([_Static(), _Boom(), _NetFail(), _Empty()])
    report = run_checks("example.com", ports=_ports(), registry=registry)
    by_id = {r.check_id: r for r in report.results}
    assert by_id["email.static"].worst is Severity.PASS
    assert by_id["dns.boom"].findings[0].severity is Severity.ERROR
    assert "RuntimeError" in by_id["dns.boom"].findings[0].detail
    assert by_id["web.netfail"].findings[0].detail == "connection refused"
    assert by_id["tls.empty"].findings[0].title == "No result"


def test_total_timeout_marks_unfinished_checks() -> None:
    release = threading.Event()
    registry = CheckRegistry([_Static(), _Slow(release)])
    started = time.monotonic()
    report = run_checks(
        "example.com", options=ScanOptions(total_timeout=0.2), ports=_ports(), registry=registry
    )
    release.set()
    assert time.monotonic() - started < 3
    slow = next(r for r in report.results if r.check_id == "headers.slow")
    assert slow.findings[0].severity is Severity.ERROR
    assert "time" in slow.findings[0].title


def test_options_are_validated_and_normalized() -> None:
    dns = FakeResolver()
    options = ScanOptions(dkim_selectors=("Sel1", "sel1"), subdomains=("www", "API.example.com."))
    run_checks("example.com", ["email", "dns"], options, ports=_ports(dns))
    names = {name for name, _ in dns.queries}
    assert "sel1._domainkey.example.com" in names
    assert "www.example.com" in names
    assert "api.example.com" in names


@pytest.mark.parametrize(
    "options",
    [
        ScanOptions(subdomains=("evil.test",)),
        ScanOptions(subdomains=("https://www.example.com",)),
        ScanOptions(dkim_selectors=("bad selector",)),
        ScanOptions(dkim_selectors=("",)),
        ScanOptions(dkim_selectors=tuple(f"s{i}" for i in range(25))),
    ],
)
def test_bad_options_rejected(options: ScanOptions) -> None:
    with pytest.raises(InvalidTargetError):
        run_checks("example.com", options=options, ports=_ports())


def test_registry_rejects_duplicates() -> None:
    with pytest.raises(ValueError):
        CheckRegistry([_Static(), _Static()])


def test_resolve_groups_defaults_to_all() -> None:
    assert resolve_groups(None) == ALL_GROUPS
    assert resolve_groups(["web", "email", "web"]) == ("email", "web")


def test_check_ids_are_unique_and_grouped() -> None:
    checks = default_registry().all()
    assert len({c.id for c in checks}) == len(checks)
    assert all(c.id.startswith(c.group + ".") for c in checks)


def test_caching_resolver_reuses_answers_and_errors() -> None:
    inner = FakeResolver().add("a.test", "TXT", "x")
    inner.failing.add("bad.test")
    cache = CachingResolver(inner)
    assert cache.resolve("a.test", "TXT").records == ("x",)
    assert cache.resolve("A.TEST.", "txt").records == ("x",)
    for _ in range(2):
        with pytest.raises(DnsLookupError):
            cache.resolve("bad.test", "TXT")
    assert len(inner.queries) == 2


def test_run_one_measures_duration() -> None:
    result = run_one(_Static(), make_ctx())
    assert result.duration_ms >= 0
    assert result.title == "static"


def test_nxdomain_target_raises_before_any_check_runs() -> None:
    dns = FakeResolver(nxdomain={"nope.invalid"})
    with pytest.raises(DomainNotFoundError, match=r"nope\.invalid does not exist \(NXDOMAIN\)"):
        run_checks("nope.invalid", ports=_ports(dns))
    assert dns.queries == [("nope.invalid", "A"), ("nope.invalid", "CNAME")]


def test_nodata_target_is_scanned() -> None:
    dns = FakeResolver().add("mail-only.example", "MX", "10 mx.example.net.")
    report = run_checks("mail-only.example", ["email"], ports=_ports(dns))
    assert report.results


def test_dns_failure_on_target_is_not_reported_as_missing() -> None:
    dns = FakeResolver(failing={"example.com"})
    report = run_checks("example.com", ["email"], ports=_ports(dns))
    assert report.results


def test_cname_to_missing_name_is_scanned() -> None:
    dns = FakeResolver(nxdomain={"old.example.com"})
    dns.add("old.example.com", "CNAME", "gone.example.net.")
    report = run_checks("old.example.com", ["dns"], ports=_ports(dns))
    assert report.results


def test_existence_lookup_uses_the_scan_cache() -> None:
    inner = FakeResolver()
    ports = Ports(CachingResolver(inner), FakeHttp(), FakeTls(), FixedClock())
    run_checks("example.com", ports=ports)
    assert inner.queries.count(("example.com", "A")) == 1
