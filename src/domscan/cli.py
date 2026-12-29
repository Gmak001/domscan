"""Command-line interface: parse arguments, run the scan, render, set the exit code."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from domscan.__about__ import __version__
from domscan.app import ScanOptions, run_checks
from domscan.domain import (
    ALL_GROUPS,
    DomainNotFoundError,
    DomscanError,
    InvalidTargetError,
    Report,
    Severity,
)
from domscan.report import TextRenderer, render_json

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_RUNTIME = 3
EXIT_INTERRUPTED = 130  # 128 + SIGINT
EXIT_BROKEN_PIPE = 141  # 128 + SIGPIPE
MIN_TIMEOUT = 1.0
MAX_TIMEOUT = 120.0

_DESCRIPTION = (
    "Passive security configuration checks for a domain: email authentication, "
    "HTTP security headers, TLS, DNS and well-known files."
)
_EPILOG = (
    "Only check domains you own or are authorized to assess. "
    "Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage error, 3 network/runtime error, "
    "130 interrupted, 141 output pipe closed."
)


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(prog="domscan", description=_DESCRIPTION, epilog=_EPILOG)
    parser.add_argument("domain", help="hostname to check, e.g. example.com")
    groups = parser.add_argument_group("check groups (default: all)")
    for group in ALL_GROUPS:
        groups.add_argument(f"--{group}", action="store_true", help=f"run {group} checks")
    output = parser.add_argument_group("output")
    output.add_argument("--json", action="store_true", help="print JSON instead of text")
    output.add_argument("--output", metavar="FILE", type=Path, help="write the report to FILE")
    output.add_argument("--quiet", action="store_true", help="text output: hide PASS and INFO")
    output.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    options = parser.add_argument_group("options")
    options.add_argument(
        "--dkim-selector",
        metavar="NAME",
        action="append",
        default=[],
        help="additional DKIM selector to try (repeatable)",
    )
    options.add_argument(
        "--subdomain",
        metavar="NAME",
        action="append",
        default=[],
        help="subdomain to check for a dangling CNAME (repeatable; never enumerated)",
    )
    options.add_argument(
        "--timeout",
        metavar="SECONDS",
        type=_timeout,
        default=10.0,
        help=f"per-request network timeout ({MIN_TIMEOUT:g}-{MAX_TIMEOUT:g}, default 10)",
    )
    options.add_argument(
        "--fail-on",
        choices=("warn", "fail"),
        default="fail",
        help="lowest severity that makes the exit code 1 (default: fail)",
    )
    options.add_argument(
        "--allow-private",
        action="store_true",
        help="allow connections to private, loopback and link-local addresses",
    )
    options.add_argument("--debug", action="store_true", help="log to stderr, show tracebacks")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _timeout(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not MIN_TIMEOUT <= value <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be between {MIN_TIMEOUT:g} and {MAX_TIMEOUT:g}")
    return value


def exit_code(report: Report, fail_on: str) -> int:
    """0 clean, 1 findings at or above ``fail_on``, 3 if a check could not complete."""
    threshold = Severity.WARN if fail_on == "warn" else Severity.FAIL
    severities = {f.severity for f in report.findings}
    if any(threshold <= s <= Severity.FAIL for s in severities):
        return EXIT_FINDINGS
    if Severity.ERROR in severities:
        return EXIT_RUNTIME
    return EXIT_OK


def main(argv: Sequence[str] | None = None, stdout: TextIO | None = None) -> int:
    """Entry point. Returns the process exit code."""
    out = stdout or sys.stdout
    try:
        return _main(argv, out)
    except KeyboardInterrupt:
        sys.stderr.write("domscan: interrupted\n")
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        _discard_stdout(out)
        return EXIT_BROKEN_PIPE


def _discard_stdout(out: TextIO) -> None:
    """Point a closed stdout at the null device so the flush at exit stays quiet."""
    if out is not sys.stdout:
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError):
        pass


def _main(argv: Sequence[str] | None, out: TextIO) -> int:
    err = sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    _configure_logging(args.debug)
    selected = [g for g in ALL_GROUPS if getattr(args, g)]
    options = ScanOptions(
        dkim_selectors=tuple(args.dkim_selector),
        subdomains=tuple(args.subdomain),
        timeout=args.timeout,
        allow_private=args.allow_private,
    )
    try:
        report = run_checks(args.domain, selected, options)
    except (InvalidTargetError, DomainNotFoundError) as exc:
        err.write(f"domscan: error: {exc}\n")
        return EXIT_USAGE
    except DomscanError as exc:
        err.write(f"domscan: error: {exc}\n")
        return EXIT_RUNTIME
    except Exception as exc:
        if args.debug:
            raise
        err.write(f"domscan: unexpected error: {exc.__class__.__name__}. Re-run with --debug.\n")
        return EXIT_RUNTIME
    if args.json:
        text = render_json(report)
    else:
        color = not args.no_color and args.output is None and _supports_color(out)
        text = TextRenderer(color=color, quiet=args.quiet).render(report)
    if not _write(text, args.output, out, err):
        return EXIT_RUNTIME
    return exit_code(report, args.fail_on)


def _write(text: str, path: Path | None, out: TextIO, err: TextIO) -> bool:
    if path is None:
        _make_unicode_safe(out)
        out.write(text)
        out.flush()
        return True
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        err.write(f"domscan: error: cannot write {path}: {exc.strerror or exc}\n")
        return False
    return True


def _configure_logging(debug: bool) -> None:
    if not debug:
        return
    logger = logging.getLogger("domscan")
    logger.setLevel(logging.DEBUG)
    if not any(getattr(h, "_domscan_cli", False) for h in logger.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        handler._domscan_cli = True  # type: ignore[attr-defined]
        logger.addHandler(handler)


def _make_unicode_safe(stream: TextIO) -> None:
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        reconfigure(errors="backslashreplace")


def _supports_color(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR") or not stream.isatty():
        return False
    return os.name != "nt" or _enable_windows_vt(stream)


def _enable_windows_vt(stream: TextIO) -> bool:  # pragma: no cover - Windows console only
    """Turn on ANSI escape processing for a Windows console stream."""
    if sys.platform != "win32":
        return False
    import ctypes  # noqa: PLC0415 - Windows-only modules
    import msvcrt  # noqa: PLC0415

    try:
        kernel32 = ctypes.windll.kernel32
        handle = msvcrt.get_osfhandle(stream.fileno())
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except (AttributeError, OSError, ValueError):
        return False
