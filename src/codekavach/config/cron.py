"""Cron expressions with five fields, in UTC.

Owning epic: E34.

``minute hour day-of-month month day-of-week``. A field is ``*``, a number, a range ``1-5``, a step
``*/15`` or ``1-30/2``, or several of these separated by commas; Sunday is 0 or 7. When both days
are restricted either one is enough, as in every cron. Names (``mon``) and ``@weekly`` are not read.
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

_BOUNDS: Final = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
_PART: Final = re.compile(r"(?:(\*)|(\d{1,2})(?:-(\d{1,2}))?)(?:/(\d{1,2}))?")
HORIZON: Final = timedelta(days=4 * 366)  # 29 February comes once in four years


@dataclass(frozen=True)
class Cron:
    """A parsed expression."""

    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]  # 0 is Sunday
    any_day: bool
    any_weekday: bool

    @classmethod
    def parse(cls, text: str) -> "Cron":
        """The expression ``text``.

        Raises:
            ValueError: it is not one, or names a time that never comes.
        """
        fields = text.split()
        if len(fields) != len(_BOUNDS):
            raise ValueError("a cron expression has five fields")
        values = [_field(field, *bounds) for field, bounds in zip(fields, _BOUNDS, strict=True)]
        cron = cls(
            minutes=values[0], hours=values[1], days=values[2], months=values[3],
            weekdays=frozenset(day % 7 for day in values[4]),
            any_day=fields[2].startswith("*"), any_weekday=fields[4].startswith("*"),
        )  # fmt: skip
        cron.after(datetime(2024, 1, 1, tzinfo=UTC))
        return cron

    def _on(self, day: datetime) -> bool:
        by_date = day.day in self.days
        by_weekday = day.isoweekday() % 7 in self.weekdays
        if self.any_day or self.any_weekday:
            return by_date and by_weekday
        return by_date or by_weekday

    def after(self, moment: datetime) -> datetime:
        """The first time strictly after ``moment``."""
        start = moment.astimezone(UTC).replace(second=0, microsecond=0) + timedelta(minutes=1)
        day = start.replace(hour=0, minute=0)
        while day < start + HORIZON:
            if day.month in self.months and self._on(day):
                for hour in sorted(self.hours):
                    for minute in sorted(self.minutes):
                        found = day.replace(hour=hour, minute=minute)
                        if found >= start:
                            return found
            day += timedelta(days=1)
        raise ValueError("this cron expression names a day that does not exist")


def _field(text: str, low: int, high: int) -> frozenset[int]:
    chosen: set[int] = set()
    for part in text.split(","):
        match = _PART.fullmatch(part)
        if match is None:
            raise ValueError("a field of the cron expression cannot be read")
        star, first, last, step = match.groups()
        begin = low if star else int(first)
        end = high if star or (step and last is None) else int(last or first)
        if not (low <= begin <= end <= high) or step == "0" or (step and int(step) == 0):
            raise ValueError("a field of the cron expression is out of range")
        chosen.update(range(begin, end + 1, int(step or 1)))
    return frozenset(chosen)
