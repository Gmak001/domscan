"""Oversized bodies and headers, and terminal-escape injection."""

from __future__ import annotations

import time
from datetime import datetime, timezone

import pytest

from domscan.adapters.http_safe import SafeHttpClient
from domscan.domain import CheckResult, Finding, NetworkError, Report, Severity, Target
from domscan.report import TextRenderer, render_json, sanitize
from tests.fakes import FakeResolver
from tests.local_server import DRIP_SECONDS, LOOPBACK, LoopbackOnlyPolicy, serve


def _client(max_body: int = 1_048_576) -> SafeHttpClient:
    dns = FakeResolver().add("site.test", "A", LOOPBACK)
    return SafeHttpClient(dns, LoopbackOnlyPolicy(), timeout=5, max_body=max_body)


def test_body_is_capped() -> None:
    with serve() as port:
        response = _client(max_body=1024).get(f"http://site.test:{port}/big")
    assert len(response.body) == 1024
    assert response.truncated


def test_default_cap_is_one_megabyte() -> None:
    with serve() as port:
        response = _client().get(f"http://site.test:{port}/big")
    assert len(response.body) == 1_048_576
    assert response.truncated


def test_per_request_limit_and_headers_only() -> None:
    with serve() as port:
        client = _client()
        small = client.get(f"http://site.test:{port}/big", max_body=10)
        none = client.get(f"http://site.test:{port}/big", max_body=0)
        larger_than_client_cap = _client(max_body=100).get(
            f"http://site.test:{port}/big", max_body=10_000
        )
    assert (len(small.body), small.truncated) == (10, True)
    assert (none.body, none.truncated) == (b"", True)
    assert len(larger_than_client_cap.body) == 100


def test_too_many_headers() -> None:
    with serve() as port, pytest.raises(NetworkError):
        _client().get(f"http://site.test:{port}/many-headers")


def test_header_bytes_capped() -> None:
    with serve() as port, pytest.raises(NetworkError, match="exceed"):
        _client().get(f"http://site.test:{port}/fat-headers")


def test_escape_in_header_is_neutralized_in_output() -> None:
    with serve() as port:
        response = _client().get(f"http://site.test:{port}/evil-header")
    server = response.header("X-Evil") or ""
    assert "\x1b" in server
    report = _report(Finding("headers.version_leak", Severity.WARN, "leak", evidence=(server,)))
    for text in (TextRenderer(color=False).render(report), render_json(report)):
        assert "\x1b" not in text
        assert "\x07" not in text
        assert "\\u001b" not in text


EVIL = [
    "\x1b[2J\x1b[Hcleared",
    "\x1b]0;title\x07",
    "\x1b]8;;http://evil.test\x1b\\link\x1b]8;;\x1b\\",
    "\x9b31mred",
    "bidi\u202eexe.txt",
    "isolate\u2066x\u2069",
    "zero\u200bwidth",
    "nul\x00byte",
    "line\nbreak\rcarriage",
    "del\x7fchar",
    "bom\ufeff",
    "\x1bPdcs payload\x1b\\",
]


@pytest.mark.parametrize("value", EVIL)
def test_sanitize_removes_dangerous_sequences(value: str) -> None:
    clean = sanitize(value)
    assert all(ch.isprintable() or ch == " " for ch in clean), repr(clean)
    for forbidden in ("\x1b", "\x9b", "\u202e", "\u2066", "\u200b", "\ufeff", "\n", "\r"):
        assert forbidden not in clean


def test_sanitize_keeps_normal_text_and_truncates() -> None:
    assert (
        sanitize("v=spf1 include:_spf.example.com -all") == "v=spf1 include:_spf.example.com -all"
    )
    assert sanitize("b\u00fccher") == "b\u00fccher"
    assert len(sanitize("x" * 5000, 100)) == 100


def test_txt_record_injection_in_text_report() -> None:
    record = "v=spf1 \x1b[31m-all\x1b[0m \u202eevil"
    report = _report(Finding("email.spf", Severity.PASS, record, record, record, (record,)))
    rendered = TextRenderer(color=True).render(report)
    assert "\x1b[31m-all" not in rendered
    assert "\u202e" not in rendered


def _report(*findings: Finding) -> Report:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    result = CheckResult(findings[0].check_id, "headers", "t", findings)
    return Report(Target("example.com", "example.com"), now, now, (result,), "0")


def _slow_client() -> SafeHttpClient:
    dns = FakeResolver().add("site.test", "A", LOOPBACK)
    return SafeHttpClient(dns, LoopbackOnlyPolicy(), timeout=0.5)


def test_dripped_headers_hit_the_deadline() -> None:
    with serve() as port:
        start = time.monotonic()
        with pytest.raises(NetworkError):
            _slow_client().get(f"http://site.test:{port}/drip-headers")
        elapsed = time.monotonic() - start
    assert elapsed < DRIP_SECONDS / 2


def test_dripped_body_is_truncated_at_the_deadline() -> None:
    with serve() as port:
        start = time.monotonic()
        response = _slow_client().get(f"http://site.test:{port}/drip-body")
        elapsed = time.monotonic() - start
    assert response.truncated
    assert 0 < len(response.body) < 100_000
    assert elapsed < DRIP_SECONDS / 2
