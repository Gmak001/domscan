"""Check registry and group selection."""

from __future__ import annotations

from collections.abc import Iterable

from domscan.checks import ALL_CHECKS, Check
from domscan.domain.errors import InvalidTargetError
from domscan.domain.models import ALL_GROUPS, Group


class CheckRegistry:
    """An ordered set of checks with unique ids."""

    def __init__(self, checks: Iterable[Check]) -> None:
        self._checks: list[Check] = []
        ids: set[str] = set()
        for check in checks:
            if check.id in ids:
                raise ValueError(f"duplicate check id {check.id}")
            ids.add(check.id)
            self._checks.append(check)

    def all(self) -> tuple[Check, ...]:
        """Every registered check in registration order."""
        return tuple(self._checks)

    def select(self, groups: Iterable[str] | None = None) -> tuple[Check, ...]:
        """Checks belonging to ``groups`` (all groups if None or empty)."""
        wanted = resolve_groups(groups)
        return tuple(c for c in self._checks if c.group in wanted)


def resolve_groups(groups: Iterable[str] | None) -> tuple[Group, ...]:
    """Validate group names; None or empty means every group."""
    chosen = list(dict.fromkeys(groups or ()))
    unknown = [g for g in chosen if g not in ALL_GROUPS]
    if unknown:
        raise InvalidTargetError(f"unknown check group(s): {', '.join(unknown)}")
    return tuple(g for g in ALL_GROUPS if g in chosen) or ALL_GROUPS


def default_registry() -> CheckRegistry:
    """Registry containing every built-in check."""
    return CheckRegistry(cls() for cls in ALL_CHECKS)
