from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
import time
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from domscan import cli
from domscan.__about__ import __version__
from domscan.app import Ports, ScanOptions
from domscan.app import run_checks as real_run_checks
from domscan.domain import CheckResult, DomscanError, Finding, Report, Severity, Target
from tests.fakes import FakeHttp, FakeResolver, FakeTls, FixedClock


@pytest.fixture
def captured(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Route run_checks to fakes and record the arguments it received."""
    seen: dict[str, Any] = {}

    def fake_run(domain: str, groups: Iterable[str], options: ScanOptions) -> Report:
        seen.update(domain=domain, groups=list(groups), options=options)
        ports = Ports(FakeResolver(), FakeHttp(), FakeTls(), FixedClock())
        return real_run_checks(domain, groups, options, ports=ports)

    monkeypatch.setattr(cli, "run_checks", fake_run)
    return seen


def _run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    return cli.main(list(argv), stdout=out), out.getvalue()


def test_text_output_and_exit_code(captured: dict[str, Any]) -> None:
    code, out = _run("example.com", "--dns", "--no-color")
    assert code == cli.EXIT_OK
    assert "domscan" in out
    assert "DNSSEC" in out
    assert captured["groups"] == ["dns"]


def test_json_output(captured: dict[str, Any]) -> None:
    code, out = _run("example.com", "--email", "--json")
    data = json.loads(out)
    assert data["target"]["ascii"] == "example.com"
    assert {r["group"] for r in data["results"]} == {"email"}
    assert code == cli.EXIT_FINDINGS  # no SPF / no DMARC are FAIL


def test_fail_on_warn(captured: dict[str, Any]) -> None:
    code, _ = _run("example.com", "--dns", "--fail-on", "warn")
    assert code == cli.EXIT_FINDINGS


def test_errors_give_runtime_exit_code(captured: dict[str, Any]) -> None:
    code, _ = _run("example.com", "--web", "--quiet")
    assert code == cli.EXIT_RUNTIME  # security.txt could not be retrieved is ERROR
    code, _ = _run("example.com", "--headers")
    assert code == cli.EXIT_RUNTIME


def test_options_passed_through(captured: dict[str, Any]) -> None:
    _run(
        "example.com",
        "--dkim-selector",
        "s1",
        "--dkim-selector",
        "s2",
        "--subdomain",
        "www",
        "--timeout",
        "3",
        "--allow-private",
    )
    options = captured["options"]
    assert options.dkim_selectors == ("s1", "s2")
    assert options.subdomains == ("www",)
    assert options.timeout == 3.0
    assert options.allow_private
    assert captured["groups"] == []


def test_output_file(captured: dict[str, Any], tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    code, out = _run("example.com", "--dns", "--json", "--output", str(target))
    assert out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["schema_version"] == "1"
    assert code == cli.EXIT_OK


def test_output_file_unwritable(captured: dict[str, Any], tmp_path: Path) -> None:
    code, _ = _run("example.com", "--dns", "--output", str(tmp_path / "missing" / "r.txt"))
    assert code == cli.EXIT_RUNTIME


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["example.com", "--timeout", "0"],
        ["example.com", "--timeout", "abc"],
        ["example.com", "--fail-on", "info"],
        ["example.com", "--bogus"],
    ],
)
def test_usage_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(argv) == cli.EXIT_USAGE


@pytest.mark.parametrize(
    "domain", ["https://example.com", "example.com:443", "10.0.0.1", "*.example.com"]
)
def test_invalid_domain_is_usage_error(
    domain: str, captured: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    code, _ = _run(domain)
    assert code == cli.EXIT_USAGE
    assert "error" in capsys.readouterr().err


def test_bad_subdomain_is_usage_error(captured: dict[str, Any]) -> None:
    assert _run("example.com", "--subdomain", "other.test")[0] == cli.EXIT_USAGE


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_unexpected_error_hidden_without_debug(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def explode(*args: object, **kwargs: object) -> Report:
        raise RuntimeError("secret internals")

    monkeypatch.setattr(cli, "run_checks", explode)
    assert _run("example.com")[0] == cli.EXIT_RUNTIME
    err = capsys.readouterr().err
    assert "secret internals" not in err
    assert "Traceback" not in err
    assert "--debug" in err
    with pytest.raises(RuntimeError):
        _run("example.com", "--debug")


def test_domscan_error_is_runtime_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **kwargs: object) -> Report:
        raise DomscanError("resolver unavailable")

    monkeypatch.setattr(cli, "run_checks", fail)
    assert _run("example.com")[0] == cli.EXIT_RUNTIME


def _report_with(*severities: Severity) -> Report:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    findings = tuple(Finding("x.y", s, "t") for s in severities)
    return Report(
        Target("example.com", "example.com"),
        now,
        now,
        (CheckResult("x.y", "dns", "x", findings),),
        "0",
    )


@pytest.mark.parametrize(
    ("severities", "fail_on", "expected"),
    [
        ((Severity.PASS, Severity.INFO), "fail", 0),
        ((Severity.WARN,), "fail", 0),
        ((Severity.WARN,), "warn", 1),
        ((Severity.FAIL,), "fail", 1),
        ((Severity.ERROR,), "fail", 3),
        ((Severity.ERROR, Severity.FAIL), "fail", 1),
        ((Severity.ERROR, Severity.WARN), "fail", 3),
    ],
)
def test_exit_code_matrix(severities: tuple[Severity, ...], fail_on: str, expected: int) -> None:
    assert cli.exit_code(_report_with(*severities), fail_on) == expected


def test_no_color_env(monkeypatch: pytest.MonkeyPatch) -> None:
    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setenv("NO_COLOR", "1")
    assert not cli._supports_color(Tty())
    monkeypatch.delenv("NO_COLOR")
    assert not cli._supports_color(io.StringIO())


def test_debug_enables_logging(captured: dict[str, Any]) -> None:
    code, _ = _run("example.com", "--dns", "--debug")
    assert code == cli.EXIT_OK
    logger = logging.getLogger("domscan")
    assert logger.level == logging.DEBUG
    handlers = len(logger.handlers)
    _run("example.com", "--dns", "--debug")
    assert len(logger.handlers) == handlers
    logger.setLevel(logging.NOTSET)


@pytest.fixture
def missing_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    """Route run_checks to a resolver that answers NXDOMAIN for nope.invalid."""

    def fake_run(domain: str, groups: Iterable[str], options: ScanOptions) -> Report:
        dns = FakeResolver(nxdomain={"nope.invalid"})
        ports = Ports(dns, FakeHttp(), FakeTls(), FixedClock())
        return real_run_checks(domain, groups, options, ports=ports)

    monkeypatch.setattr(cli, "run_checks", fake_run)


@pytest.mark.parametrize("extra", [[], ["--json"]])
def test_nxdomain_is_usage_error_with_empty_stdout(
    extra: list[str], missing_domain: None, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _run("nope.invalid", *extra)
    assert code == cli.EXIT_USAGE
    assert out == ""
    assert capsys.readouterr().err == "domscan: error: nope.invalid does not exist (NXDOMAIN)\n"


STUCK_SCRIPT = """
import sys, threading
from domscan import cli
from domscan.app import CheckRegistry, Ports, ScanOptions, run_checks
from domscan.checks.base import BaseCheck
from tests.fakes import FakeHttp, FakeResolver, FakeTls, FixedClock

class Stuck(BaseCheck):
    id = "dns.stuck"
    group = "dns"
    title = "stuck"

    def run(self, ctx):
        threading.Event().wait()

def fake_run(domain, groups, options):
    ports = Ports(FakeResolver(), FakeHttp(), FakeTls(), FixedClock())
    options = ScanOptions(total_timeout=0.5)
    return run_checks(domain, groups, options, ports=ports, registry=CheckRegistry([Stuck()]))

cli.run_checks = fake_run
sys.exit(cli.main(["example.com", "--json"]))
"""


def test_process_exits_after_total_timeout_with_stuck_worker() -> None:
    root = Path(__file__).parent.parent
    start = time.monotonic()
    proc = subprocess.run(  # noqa: S603 - fixed interpreter and script
        [sys.executable, "-c", STUCK_SCRIPT],
        check=False,
        cwd=root,
        capture_output=True,
        timeout=30,
    )
    assert time.monotonic() - start < 15
    assert proc.returncode == cli.EXIT_RUNTIME
    assert b"did not finish in time" in proc.stdout


class _ClosedPipe(io.StringIO):
    def write(self, s: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")


def test_broken_pipe_exits_quietly(
    captured: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(["example.com", "--dns"], stdout=_ClosedPipe())
    assert code == cli.EXIT_BROKEN_PIPE
    assert capsys.readouterr().err == ""


def test_ctrl_c_exits_without_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupted(*args: object) -> Report:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_checks", interrupted)
    code, out = _run("example.com")
    assert code == cli.EXIT_INTERRUPTED
    assert out == ""
    assert capsys.readouterr().err == "domscan: interrupted\n"
