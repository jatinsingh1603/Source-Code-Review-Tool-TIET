"""The cost ceiling that holds across the scans of one day (E22-03)."""

import math
import os
from datetime import UTC, datetime
from pathlib import Path

from codekavach.config.models.llm import BudgetSettings
from codekavach.core.store.spend import SPEND_FILE, DailySpend
from codekavach.llm.budget import Prices, ScanBudget
from codekavach.llm.providers.base import Usage

PRICES = Prices(input_per_mtok=1_000_000.0, output_per_mtok=0.0)  # one dollar a token
LIMITS = BudgetSettings(max_cost_usd_per_day=10.0)
MONDAY = datetime(2026, 1, 5, 23, 0, tzinfo=UTC)
TUESDAY = datetime(2026, 1, 6, 0, 1, tzinfo=UTC)


def _budget(state: Path, now: datetime = MONDAY) -> ScanBudget:
    return ScanBudget(LIMITS, PRICES, daily=DailySpend(state, now=lambda: now))


def test_a_second_scan_of_the_day_counts_what_the_first_spent(tmp_path: Path) -> None:
    first = _budget(tmp_path)
    first.record(Usage(input_tokens=6, output_tokens=0))
    assert first.exhausted() is None
    second = _budget(tmp_path)
    second.record(Usage(input_tokens=4, output_tokens=0))
    assert second.exhausted() == "max_cost_usd_per_day"
    assert _budget(tmp_path, TUESDAY).exhausted() is None


def test_a_damaged_spend_file_stops_requests(tmp_path: Path) -> None:
    (tmp_path / SPEND_FILE).write_text("not json", encoding="utf-8")
    assert DailySpend(tmp_path).total() == math.inf
    assert _budget(tmp_path).exhausted() == "max_cost_usd_per_day"


def test_a_lock_left_by_a_dead_process_is_taken_over(tmp_path: Path) -> None:
    lock = (tmp_path / SPEND_FILE).with_suffix(".lock")
    lock.write_bytes(b"")
    os.utime(lock, (0, 0))
    assert DailySpend(tmp_path).total() == 0.0
    assert not lock.exists()


def test_without_prices_the_daily_ceiling_cannot_be_applied(tmp_path: Path) -> None:
    budget = ScanBudget(LIMITS, Prices(), daily=DailySpend(tmp_path))
    budget.record(Usage(input_tokens=100, output_tokens=100))
    assert budget.exhausted() is None
    assert not (tmp_path / SPEND_FILE).exists()
