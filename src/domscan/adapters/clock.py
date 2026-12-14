"""System clock adapter."""

from __future__ import annotations

from datetime import datetime, timezone


class SystemClock:
    """Current UTC time from the operating system."""

    def now(self) -> datetime:
        """Timezone-aware current UTC time."""
        return datetime.now(timezone.utc)
