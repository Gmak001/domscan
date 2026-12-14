"""Homograph and Unicode trickery in hostnames."""

from __future__ import annotations

import pytest

from domscan.domain import InvalidTargetError, parse_target


@pytest.mark.parametrize(
    "raw",
    [
        "p\u0430ypal.com",  # Cyrillic small a inside a Latin label
        "xn--pypal-4ve.com",  # same, already punycoded
        "g\u03bfogle.com",  # Greek omicron inside Latin label
        "exa\u200bmple.com",  # zero-width space
        "exa\u200dmple.com",  # zero-width joiner
        "example\u202e.com",  # right-to-left override
        "example\u2066.com",  # left-to-right isolate
        "example\x1b[31m.com",  # terminal escape
        "example\x00.com",  # NUL
        "example\n.com",  # newline inside
        "example\uff0ecom",  # fullwidth full stop
        "example\u3002com",  # ideographic full stop
        "ex\u00adample.com",  # soft hyphen, removed by nameprep
        "\U0001f600.com",  # symbol, not a letter
    ],
)
def test_spoofing_inputs_rejected(raw: str) -> None:
    with pytest.raises(InvalidTargetError):
        parse_target(raw)


def test_single_script_cyrillic_label_allowed() -> None:
    target = parse_target("\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444")  # Cyrillic only
    assert target.ascii_hostname.startswith("xn--")
    assert target.hostname == "\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444"


def test_fullwidth_letters_are_normalized_or_rejected() -> None:
    try:
        target = parse_target("\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com")
    except InvalidTargetError:
        return
    assert target.ascii_hostname == "example.com"
