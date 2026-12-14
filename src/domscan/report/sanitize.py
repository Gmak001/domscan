"""Make network-derived strings safe to print to a terminal or embed in JSON."""

from __future__ import annotations

import re

DEFAULT_MAX_LENGTH = 1000

_ESCAPE_SEQUENCES = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"  # DCS, SOS, PM, APC
    r"|\x1b[@-Z\\-_]"  # two-byte sequences
    r"|\x9b[0-?]*[ -/]*[@-~]"  # 8-bit CSI
)
_WHITESPACE_CONTROLS = re.compile(r"[\t\n\r\v\f\u0085\u2028\u2029]+")
_UNSAFE_CHARS = re.compile(
    "["
    "\x00-\x1f\x7f-\x9f"  # C0, DEL, C1
    "\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff"  # bidi, zero-width
    "\ufff9-\ufffb"
    "]"
)


def sanitize(value: str, max_length: int = DEFAULT_MAX_LENGTH) -> str:
    """Strip escape sequences, control and bidi characters; collapse line breaks.

    The result is a single line no longer than ``max_length`` characters.
    """
    text = _ESCAPE_SEQUENCES.sub("", value)
    text = _WHITESPACE_CONTROLS.sub(" ", text)
    text = _UNSAFE_CHARS.sub("", text)
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text
