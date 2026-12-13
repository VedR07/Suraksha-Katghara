"""Trusted clock.

The trusted service owns exactly one clock and injects it into every component that needs the
current time. Expiry checks never take time from a proposal. Tests inject a FixedClock.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Protocol

TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


class Clock(Protocol):
    """Source of the current time for the trusted process."""

    def now(self) -> datetime:
        """Return the current time as a timezone-aware UTC datetime, whole seconds."""
        ...


def _require_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("naive datetimes are not allowed; use a timezone-aware UTC datetime")
    return dt.astimezone(UTC).replace(microsecond=0)


class SystemClock:
    """Wall-clock time in UTC, truncated to whole seconds."""

    def now(self) -> datetime:
        return datetime.now(UTC).replace(microsecond=0)


class FixedClock:
    """A clock that only moves when told to. Used in tests and reproducible runs."""

    def __init__(self, at: datetime) -> None:
        self._now = _require_utc(at)

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: int) -> None:
        self._now = self._now + timedelta(seconds=seconds)


def to_ts(dt: datetime) -> str:
    """Format an aware datetime as the database timestamp format (UTC, whole seconds)."""
    return _require_utc(dt).strftime(TS_FORMAT)


def from_ts(value: str) -> datetime:
    """Parse a database timestamp. Rejects anything not in the exact fixed format."""
    if not isinstance(value, str) or not _TS_RE.fullmatch(value):
        raise ValueError(f"not a valid timestamp: {value!r}")
    return datetime.strptime(value, TS_FORMAT).replace(tzinfo=UTC)
