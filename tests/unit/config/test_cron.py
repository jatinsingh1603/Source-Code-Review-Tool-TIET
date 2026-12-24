"""Cron expressions of ``integrations.github.schedule_cron``."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from codekavach.config.cron import Cron

pytestmark = pytest.mark.unit
START = datetime(2026, 12, 24, 10, 17, 30, tzinfo=UTC)  # a Thursday


@pytest.mark.parametrize(
    ("text", "due"),
    [
        ("* * * * *", (12, 24, 10, 18)),
        ("*/15 * * * *", (12, 24, 10, 30)),
        ("0 3 * * 1", (12, 28, 3, 0)),
        ("0 3 * * 0", (12, 27, 3, 0)),
        ("0 3 * * 7", (12, 27, 3, 0)),
        ("5,35 9-11 * * 1-5", (12, 24, 10, 35)),
        ("10-20/5 * * * *", (12, 24, 10, 20)),
        ("0 0 31 * *", (12, 31, 0, 0)),
        ("0 0 25 * 6", (12, 25, 0, 0)),  # both days are given, and either is enough
        ("0 0 26 * 5", (12, 25, 0, 0)),
    ],
)
def test_the_next_time(text: str, due: tuple[int, int, int, int]) -> None:
    assert Cron.parse(text).after(START) == datetime(2026, *due, tzinfo=UTC)


def test_the_next_time_is_never_now_and_is_utc() -> None:
    cron = Cron.parse("0 12 * * *")
    noon = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    assert cron.after(noon) == noon + timedelta(days=1)
    assert cron.after(noon.astimezone(timezone(timedelta(hours=5, minutes=30)))) == noon + (
        timedelta(days=1)
    )
    assert Cron.parse("0 0 29 2 *").after(START) == datetime(2028, 2, 29, tzinfo=UTC)


@pytest.mark.parametrize(
    "text",
    ["", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *",
     "* * * * 8", "*/0 * * * *", "5-1 * * * *", "a * * * *", "@daily", "0 0 * * mon", "1, * * * *",
     "0 0 30 2 *", "-1 * * * *"],
)  # fmt: skip
def test_what_is_no_time_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="cron expression"):
        Cron.parse(text)
