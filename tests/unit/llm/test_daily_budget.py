"""The cost ceiling that holds across the scans of one day (E22-03)."""

import math
import os
from datetime import UTC, datetime
from pathlib import Path

from codekavach.config.models.llm import BudgetSettings
from codekavach.core.store.spend import SPEND_FILE, DailySpend
from codekavach.llm.budget import Prices, Reservation, ScanBudget
from codekavach.llm.providers.base import Usage

PRICES = Prices(input_per_mtok=1_000_000.0, output_per_mtok=0.0)  # one dollar a token
LIMITS = BudgetSettings(max_cost_usd_per_day=10.0)
MONDAY = datetime(2026, 1, 5, 23, 0, tzinfo=UTC)
TUESDAY = datetime(2026, 1, 6, 0, 1, tzinfo=UTC)


def _budget(state: Path, now: datetime = MONDAY) -> ScanBudget:
    return ScanBudget(LIMITS, PRICES, daily=DailySpend(state, now=lambda: now))


def _spend(budget: ScanBudget, reserved: int, used: int) -> str | None:
    need = Reservation(reserved, 0)
    limit = budget.reserve(need)
    if limit is None:
        budget.settle(need, Usage(input_tokens=used, output_tokens=0))
    return limit


def test_a_second_scan_of_the_day_counts_what_the_first_spent(tmp_path: Path) -> None:
    assert _spend(_budget(tmp_path), 6, 6) is None
    second = _budget(tmp_path)
    assert _spend(second, 4, 4) is None
    assert _spend(second, 1, 1) == "max_cost_usd_per_day"
    assert _spend(_budget(tmp_path, TUESDAY), 1, 1) is None


def test_the_day_counts_the_worst_case_until_the_answer_is_there(tmp_path: Path) -> None:
    """Two scans at once cannot both take the last of the day's money."""
    first, second = _budget(tmp_path), _budget(tmp_path)
    need = Reservation(8, 0)
    assert first.reserve(need) is None
    assert DailySpend(tmp_path, now=lambda: MONDAY).total() == 8.0
    assert second.reserve(Reservation(3, 0)) == "max_cost_usd_per_day"
    first.settle(need, Usage(input_tokens=2, output_tokens=0))
    assert DailySpend(tmp_path, now=lambda: MONDAY).total() == 2.0
    assert _budget(tmp_path).reserve(Reservation(8, 0)) is None


def test_a_request_that_was_never_sent_costs_nothing(tmp_path: Path) -> None:
    budget = _budget(tmp_path)
    need = Reservation(5, 0)
    budget.reserve(need)
    budget.settle(need, None)
    assert DailySpend(tmp_path, now=lambda: MONDAY).total() == 0.0
    assert budget.requests == 0


def test_a_damaged_spend_file_stops_requests(tmp_path: Path) -> None:
    (tmp_path / SPEND_FILE).write_text("not json", encoding="utf-8")
    assert DailySpend(tmp_path).total() == math.inf
    assert _budget(tmp_path).reserve(Reservation(1, 0)) == "max_cost_usd_per_day"


def test_a_lock_left_by_a_dead_process_is_taken_over(tmp_path: Path) -> None:
    lock = (tmp_path / SPEND_FILE).with_suffix(".lock")
    lock.write_bytes(b"")
    os.utime(lock, (0, 0))
    assert DailySpend(tmp_path).total() == 0.0
    assert not lock.exists()


def test_without_prices_the_daily_ceiling_cannot_be_applied(tmp_path: Path) -> None:
    budget = ScanBudget(LIMITS, Prices(), daily=DailySpend(tmp_path))
    assert _spend(budget, 100, 100) is None
    assert not (tmp_path / SPEND_FILE).exists()
