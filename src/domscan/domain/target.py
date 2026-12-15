"""Hostname validation and normalization.

Only bare hostnames are accepted. URLs, paths, ports, credentials, IP
literals, wildcards and anything that is not a valid fully qualified
domain name are rejected with :class:`InvalidTargetError`.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata

from domscan.domain.errors import InvalidTargetError
from domscan.domain.models import Target

MAX_INPUT_LENGTH = 1024
MAX_HOSTNAME_LENGTH = 253
MAX_LABEL_LENGTH = 63

_LDH_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SELECTOR = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9](?:[a-z0-9_-]{0,62}))*$")
_FORBIDDEN_MARKERS = ("://", "/", "\\", "@", ":", "?", "#", "*", "%", "[", "]")
_ALLOWED_UNICODE_CATEGORIES = ("L", "M", "N")
_CONFUSABLE_SCRIPTS = frozenset({"LATIN", "CYRILLIC", "GREEK"})


def parse_target(raw: str) -> Target:
    """Validate ``raw`` and return a normalized :class:`Target`.

    Normalization: surrounding whitespace removed, lowercased, a single
    trailing dot stripped, Unicode labels converted to IDNA A-labels.
    """
    text = _precheck(raw)
    labels = text.split(".")
    ascii_labels = [_to_ascii_label(label) for label in labels]
    ascii_hostname = ".".join(ascii_labels)
    _check_structure(ascii_labels, ascii_hostname)
    unicode_hostname = ".".join(_to_unicode_label(label) for label in ascii_labels)
    return Target(hostname=unicode_hostname, ascii_hostname=ascii_hostname)


def parse_subdomain(target: Target, raw: str) -> str:
    """Validate a ``--subdomain`` value and return its A-label FQDN.

    A single label such as ``www`` is taken relative to the target. The result
    must be the target itself or a name below it.
    """
    text = raw.strip().rstrip(".") if isinstance(raw, str) else raw
    candidate = text if isinstance(text, str) and "." in text else f"{text}.{target.hostname}"
    name = parse_target(candidate).ascii_hostname
    domain = target.ascii_hostname
    if name != domain and not name.endswith("." + domain):
        raise InvalidTargetError(f"subdomain {raw!r} is not within {target.hostname}")
    return name


def parse_selector(raw: str) -> str:
    """Validate a DKIM selector (one or more DNS labels, underscores allowed)."""
    text = raw.strip().lower() if isinstance(raw, str) else ""
    if not text or len(text) > MAX_HOSTNAME_LENGTH or not _SELECTOR.match(text):
        raise InvalidTargetError(f"invalid DKIM selector {raw!r}")
    return text


def _precheck(raw: str) -> str:
    if not isinstance(raw, str):
        raise InvalidTargetError("hostname must be a string")
    if len(raw) > MAX_INPUT_LENGTH:
        raise InvalidTargetError("input is too long")
    text = raw.strip().lower()
    if not text:
        raise InvalidTargetError("hostname is empty")
    for marker in _FORBIDDEN_MARKERS:
        if marker in text:
            raise InvalidTargetError(
                "expected a bare hostname such as example.com, not a URL, path, port, "
                "credential or wildcard"
            )
    if text.endswith("."):
        text = text[:-1]
    if not text or text.startswith(".") or ".." in text:
        raise InvalidTargetError("hostname has an empty label")
    _check_characters(text)
    if is_ip_address(text):
        raise InvalidTargetError("IP addresses are not accepted; pass a hostname")
    return text


def _check_characters(text: str) -> None:
    for char in text:
        if char in "-.":
            continue
        if char.isascii():
            if not char.isalnum():
                raise InvalidTargetError(f"invalid character {char!r} in hostname")
            continue
        category = unicodedata.category(char)
        if not category.startswith(_ALLOWED_UNICODE_CATEGORIES):
            raise InvalidTargetError(f"invalid character U+{ord(char):04X} in hostname")


def is_ip_address(text: str) -> bool:
    """True if ``text`` is an IPv4 or IPv6 address literal."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _to_ascii_label(label: str) -> str:
    if label.isascii():
        if label.startswith("xn--"):
            _to_unicode_label(label)
        return label
    _reject_mixed_scripts(label)
    try:
        encoded = label.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTargetError(f"label {label!r} is not valid IDNA") from exc
    if not encoded.startswith("xn--"):
        raise InvalidTargetError(f"label {label!r} changed under IDNA mapping")
    return encoded


def _to_unicode_label(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        decoded = label[4:].encode("ascii").decode("punycode")
    except UnicodeError as exc:
        raise InvalidTargetError(f"label {label!r} is not valid punycode") from exc
    if not decoded or decoded.isascii():
        raise InvalidTargetError(f"label {label!r} is not a valid A-label")
    _check_characters(decoded)
    _reject_mixed_scripts(decoded)
    return decoded


def _reject_mixed_scripts(label: str) -> None:
    """Reject labels mixing Latin, Cyrillic and Greek letters (homograph spoofing)."""
    scripts = {_script_of(char) for char in label if char.isalpha()}
    if len(scripts & _CONFUSABLE_SCRIPTS) > 1:
        raise InvalidTargetError(
            f"label {label!r} mixes {', '.join(sorted(scripts & _CONFUSABLE_SCRIPTS))} letters"
        )


def _script_of(char: str) -> str:
    name = unicodedata.name(char, "")
    return name.split(" ", 1)[0] if name else ""


def _check_structure(labels: list[str], hostname: str) -> None:
    if len(hostname) > MAX_HOSTNAME_LENGTH:
        raise InvalidTargetError("hostname is longer than 253 characters")
    if len(labels) < 2:
        raise InvalidTargetError("hostname must be fully qualified, e.g. example.com")
    for label in labels:
        if len(label) > MAX_LABEL_LENGTH:
            raise InvalidTargetError(f"label {label[:20]!r}... is longer than 63 characters")
        if not _LDH_LABEL.match(label):
            raise InvalidTargetError(f"label {label!r} is not a valid DNS label")
        if label[2:4] == "--" and not label.startswith("xn--"):
            raise InvalidTargetError(f"label {label!r} uses a reserved '??--' prefix")
    if labels[-1].isdigit():
        raise InvalidTargetError("top-level domain cannot be numeric")
