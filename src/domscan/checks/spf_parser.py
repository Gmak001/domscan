"""SPF record parsing (RFC 7208). Pure functions, no DNS."""

from __future__ import annotations

import re
from dataclasses import dataclass

QUALIFIERS = "+-~?"
LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
KNOWN_MECHANISMS = frozenset({"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"})
_MODIFIER = re.compile(r"^([a-z][a-z0-9_.-]*)=(.*)$", re.IGNORECASE)


@dataclass(frozen=True)
class SpfTerm:
    """One mechanism or modifier."""

    qualifier: str
    name: str
    value: str
    is_modifier: bool = False


@dataclass(frozen=True)
class SpfRecord:
    """Parsed SPF record."""

    terms: tuple[SpfTerm, ...]
    errors: tuple[str, ...]

    @property
    def all_qualifier(self) -> str | None:
        """Qualifier of the ``all`` mechanism, or None if absent."""
        for term in self.terms:
            if term.name == "all" and not term.is_modifier:
                return term.qualifier
        return None

    @property
    def redirect(self) -> str | None:
        """Target of the ``redirect=`` modifier, if any."""
        return self._modifier("redirect")

    @property
    def includes(self) -> tuple[str, ...]:
        """Domains named by ``include:`` mechanisms."""
        return tuple(t.value for t in self.terms if t.name == "include" and not t.is_modifier)

    @property
    def local_lookups(self) -> int:
        """DNS-querying terms in this record alone (RFC 7208 section 4.6.4)."""
        count = sum(1 for t in self.terms if not t.is_modifier and t.name in LOOKUP_MECHANISMS)
        return count + (1 if self.redirect is not None else 0)

    @property
    def uses_ptr(self) -> bool:
        """True if the deprecated ``ptr`` mechanism is present."""
        return any(t.name == "ptr" and not t.is_modifier for t in self.terms)

    def _modifier(self, name: str) -> str | None:
        for term in self.terms:
            if term.is_modifier and term.name == name:
                return term.value
        return None


def is_spf_record(text: str) -> bool:
    """True if ``text`` starts with the ``v=spf1`` version tag."""
    lowered = text.strip().lower()
    return lowered == "v=spf1" or lowered.startswith("v=spf1 ")


def parse_spf(text: str) -> SpfRecord:
    """Parse an SPF record. Unknown or malformed terms are reported in ``errors``."""
    tokens = text.split()
    if not tokens or tokens[0].lower() != "v=spf1":
        return SpfRecord((), ("record does not start with v=spf1",))
    terms: list[SpfTerm] = []
    errors: list[str] = []
    seen_modifiers: set[str] = set()
    for token in tokens[1:]:
        term = _parse_term(token)
        if term is None:
            errors.append(f"unrecognized term {token!r}")
            continue
        if term.is_modifier:
            if term.name in seen_modifiers and term.name in ("redirect", "exp"):
                errors.append(f"duplicate {term.name}= modifier")
            seen_modifiers.add(term.name)
        terms.append(term)
    return SpfRecord(tuple(terms), tuple(errors))


def has_macro(domain_spec: str) -> bool:
    """True if a domain-spec contains SPF macros, which cannot be resolved statically."""
    return "%{" in domain_spec


def _parse_term(token: str) -> SpfTerm | None:
    modifier = _MODIFIER.match(token)
    if modifier and ":" not in modifier.group(1):
        return SpfTerm("", modifier.group(1).lower(), modifier.group(2), is_modifier=True)
    qualifier = "+"
    if token[0] in QUALIFIERS:
        qualifier, token = token[0], token[1:]
    name, _, value = token.partition(":")
    if "/" in name:
        name, _, cidr = name.partition("/")
        value = value or f"/{cidr}"
    name = name.lower()
    if name not in KNOWN_MECHANISMS:
        return None
    if name in ("include", "exists", "ip4", "ip6") and not value:
        return None
    if name == "all" and value:
        return None
    return SpfTerm(qualifier, name, value)
