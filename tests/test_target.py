from __future__ import annotations

import pytest

from domscan.domain import InvalidTargetError, parse_target


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  Example.COM.  ", "example.com"),
        ("sub.example.co.uk", "sub.example.co.uk"),
        ("a-b.example.com", "a-b.example.com"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("123.example.com", "123.example.com"),
    ],
)
def test_valid_hostnames(raw: str, expected: str) -> None:
    assert parse_target(raw).ascii_hostname == expected


def test_unicode_hostname_is_converted_to_a_label() -> None:
    target = parse_target("Bücher.example")
    assert target.ascii_hostname == "xn--bcher-kva.example"
    assert target.hostname == "bücher.example"


def test_a_label_round_trips_to_unicode_display() -> None:
    assert parse_target("xn--bcher-kva.example").hostname == "bücher.example"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "com",
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "user:pass@example.com",
        "user@example.com",
        "*.example.com",
        "example.com?x=1",
        "example.com#frag",
        "exa mple.com",
        "example..com",
        ".example.com",
        "-example.com",
        "example-.com",
        "example.123",
        "192.168.1.1",
        "::1",
        "[::1]",
        "a" * 64 + ".com",
        ("a" * 60 + ".") * 5 + "com",
        "ab--cd.example.com",
        "xn--zz.example.com",
        "example.com\\evil",
        "under_score.example.com",
        "x" * 2000,
        "example%2ecom",
    ],
)
def test_rejected_inputs(raw: str) -> None:
    with pytest.raises(InvalidTargetError):
        parse_target(raw)


def test_non_string_rejected() -> None:
    with pytest.raises(InvalidTargetError):
        parse_target(123)  # type: ignore[arg-type]


def test_trailing_dot_only_once() -> None:
    with pytest.raises(InvalidTargetError):
        parse_target("example.com..")
