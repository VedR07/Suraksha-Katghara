"""The trusted clock: injectable, UTC-only, one fixed timestamp format."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from anglers_guardrail.clock import FixedClock, SystemClock, from_ts, to_ts


def test_fixed_clock_only_moves_when_advanced() -> None:
    clock = FixedClock(datetime(2026, 6, 1, 12, tzinfo=UTC))
    assert clock.now() == clock.now() == datetime(2026, 6, 1, 12, tzinfo=UTC)
    clock.advance(90)
    assert to_ts(clock.now()) == "2026-06-01T12:01:30Z"


def test_naive_datetimes_are_rejected() -> None:
    with pytest.raises(ValueError, match="naive"):
        FixedClock(datetime(2026, 6, 1, 12))  # noqa: DTZ001
    with pytest.raises(ValueError, match="naive"):
        to_ts(datetime(2026, 6, 1, 12))  # noqa: DTZ001


def test_to_ts_converts_to_utc_and_drops_microseconds() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    assert to_ts(datetime(2026, 6, 1, 17, 30, 0, 999_999, tzinfo=ist)) == "2026-06-01T12:00:00Z"


@pytest.mark.parametrize("bad", [
    "2026-06-01 12:00:00", "2026-06-01T12:00:00+00:00", "2026-06-01T12:00:00.5Z",
    "2026-6-1T12:00:00Z", "", None, 1_780_000_000,
])
def test_from_ts_rejects_other_formats(bad) -> None:
    with pytest.raises(ValueError):
        from_ts(bad)


def test_round_trip() -> None:
    assert to_ts(from_ts("2026-06-01T12:00:00Z")) == "2026-06-01T12:00:00Z"


def test_system_clock_is_utc_whole_seconds() -> None:
    now = SystemClock().now()
    assert now.tzinfo is UTC and now.microsecond == 0
