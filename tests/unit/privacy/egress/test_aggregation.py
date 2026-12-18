"""Exposure account and budget (E26-01)."""

import datetime as dt
import json
import sys
from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.egress.aggregation import (
    AggregationBudget,
    Denominators,
    ExposureAccount,
    ExposureUnit,
    key_from_salt,
)
from tests.support.payload import segment, slice_of


def _slice(path: str, start: int, count: int):  # type: ignore[no-untyped-def]
    return slice_of(segment(path, start, ["x = 1"] * count))


def test_union_not_sum() -> None:
    account = ExposureAccount(1000)
    account.record("s1", "p", _slice("a.py", 1, 10))
    account.record("s1", "p", _slice("a.py", 5, 10))
    snap = account.snapshot("p", scope="scan", scan_id="s1")
    assert (snap.files, snap.lines) == (1, 14)
    assert abs(snap.pct - 1.4) < 1e-9


def test_engagement_spans_scans_and_providers_are_separate() -> None:
    account = ExposureAccount(100)
    account.record("s1", "p", _slice("a.py", 1, 10))
    account.record("s2", "p", _slice("b.py", 1, 10))
    account.record("s2", "q", _slice("c.py", 1, 5))
    assert account.snapshot("p", scope="engagement").lines == 20
    assert account.snapshot("p", scope="scan", scan_id="s2").lines == 10
    assert account.snapshot("q", scope="engagement").lines == 5


def test_budget_refuses_before_disclosure() -> None:
    account = ExposureAccount(100)
    account.record("s1", "p", _slice("a.py", 1, 10))
    budget = AggregationBudget(scan_pct=15.0)
    assert not account.would_exceed(budget, "s1", "p", _slice("a.py", 1, 10))  # already covered
    assert account.would_exceed(budget, "s1", "p", _slice("b.py", 1, 10))
    assert not account.would_exceed(AggregationBudget(), "s1", "p", _slice("b.py", 1, 90))


def test_engagement_ceiling_counts_earlier_scans() -> None:
    account = ExposureAccount(100)
    account.record("s1", "p", _slice("a.py", 1, 10))
    budget = AggregationBudget(engagement_pct=15.0)
    assert account.would_exceed(budget, "s2", "p", _slice("b.py", 1, 10))
    assert not account.would_exceed(budget, "s2", "p", _slice("b.py", 1, 3))


def test_persisted_account_is_path_free(tmp_path: Path) -> None:
    file = tmp_path / "exposure.json"
    account = ExposureAccount(100, path=file)
    account.record("s1", "p", _slice("secret/payments/card.py", 1, 10))
    account.save()
    assert "payments" not in file.read_text()
    if sys.platform != "win32":  # file modes are a POSIX concept
        assert oct(file.stat().st_mode & 0o777) == "0o600"
    again = ExposureAccount(100, path=file)
    assert again.snapshot("p", scope="engagement").lines == 10


@given(st.lists(st.tuples(st.integers(1, 50), st.integers(1, 20)), max_size=8))
def test_lines_never_exceed_distinct_lines(spans: list[tuple[int, int]]) -> None:
    account = ExposureAccount(10_000)
    for start, count in spans:
        account.record("s", "p", _slice("a.py", start, count))
    assert account.snapshot("p", scope="scan", scan_id="s").lines <= 70


def test_a_missing_account_file_is_a_fresh_account(tmp_path: Path) -> None:
    account = ExposureAccount(100, path=tmp_path / "exposure.json")
    assert not account.exhausted
    assert not account.would_exceed(
        AggregationBudget(scan_pct=50.0), "s", "p", _slice("a.py", 1, 5)
    )


def test_a_corrupt_account_is_exhausted_not_empty(tmp_path: Path) -> None:
    """I4: an unreadable account blocks every budgeted slice and is left for the operator."""
    for garbage in ("{not json", '{"pepper": "zz", "data": {}}', "[]", '{"data": {}}', ""):
        file = tmp_path / "exposure.json"
        file.write_text(garbage, encoding="utf-8")
        account = ExposureAccount(100, path=file)
        assert account.exhausted
        assert account.would_exceed(
            AggregationBudget(scan_pct=99.0), "s", "p", _slice("a.py", 1, 1)
        )
        assert account.would_exceed(
            AggregationBudget(engagement_pct=99.0), "s", "p", _slice("a", 1, 1)
        )
        # no ceiling below 100 percent: there is no budget to exhaust
        assert not account.would_exceed(AggregationBudget(), "s", "p", _slice("a.py", 1, 1))
        account.record("s", "p", _slice("a.py", 1, 1))
        account.save()
        assert file.read_text(encoding="utf-8") == garbage  # kept as found, never overwritten


def _keyed(path: Path, **kwargs):  # type: ignore[no-untyped-def]
    return ExposureAccount(100, path=path, key=key_from_salt(SALT), **kwargs)


SALT = ScanSalt.from_hex("11" * 32)
DENOMS = Denominators(files=10, symbols=20, lines=100)


def test_each_unit_counts_its_own_denominator() -> None:
    for unit, expected in (("file", 10.0), ("symbol", 10.0), ("line", 5.0)):
        account = ExposureAccount(100, unit=unit, denominators=DENOMS)
        account.record("s", "p", _slice("a.py", 1, 5), [("a.py", "f"), ("a.py", "g")])
        snap = account.snapshot("p", scope="scan", scan_id="s")
        assert (snap.files, snap.symbols, snap.lines) == (1, 2, 5)
        assert abs(snap.pct - expected) < 1e-9, unit


def test_the_same_symbol_twice_counts_once() -> None:
    account = ExposureAccount(100, unit=ExposureUnit.SYMBOL, denominators=DENOMS)
    account.record("s", "p", _slice("a.py", 1, 2), [("a.py", "f")])
    account.record("s", "p", _slice("a.py", 3, 2), [("a.py", "f")])
    assert account.snapshot("p", scope="scan", scan_id="s").symbols == 1


def test_a_provider_budget_is_tighter_than_the_scan_ceiling() -> None:
    account = ExposureAccount(100, unit=ExposureUnit.SYMBOL, denominators=DENOMS)
    account.record("s", "p", _slice("a.py", 1, 1), [("a.py", "f")])
    loose = AggregationBudget(scan_pct=50.0)
    tight = AggregationBudget(scan_pct=50.0, provider_pct=5.0)
    nxt = _slice("b.py", 1, 1)
    assert not account.would_exceed(loose, "s", "p", nxt, [("b.py", "g")])
    assert account.would_exceed(tight, "s", "p", nxt, [("b.py", "g")])


def test_engagement_scope_counts_earlier_scans() -> None:
    account = ExposureAccount(100, unit=ExposureUnit.SYMBOL, denominators=DENOMS)
    account.record("s1", "p", _slice("a.py", 1, 1), [("a.py", "f"), ("a.py", "g")])
    nxt = _slice("b.py", 1, 1)
    per_scan = AggregationBudget(scan_pct=12.0, scope="scan")
    engagement = AggregationBudget(scan_pct=12.0, scope="engagement")
    assert not account.would_exceed(per_scan, "s2", "p", nxt, [("b.py", "h")])
    assert account.would_exceed(engagement, "s2", "p", nxt, [("b.py", "h")])


def test_a_resumed_scan_does_not_count_twice(tmp_path: Path) -> None:
    file = tmp_path / "exposure.json"
    first = _keyed(file, unit="symbol", denominators=DENOMS)
    first.record("s", "p", _slice("a.py", 1, 3), [("a.py", "f")])
    first.save()
    resumed = _keyed(file, unit="symbol", denominators=DENOMS)
    resumed.record("s", "p", _slice("a.py", 1, 3), [("a.py", "f")])
    snap = resumed.snapshot("p", scope="engagement")
    assert (snap.files, snap.symbols, snap.lines) == (1, 1, 3)


def test_retention_prunes_old_scans_at_load(tmp_path: Path) -> None:
    file = tmp_path / "exposure.json"
    old = _keyed(file, today=dt.date(2026, 1, 1))
    old.record("s-old", "p", _slice("a.py", 1, 3))
    old.save()
    kept = _keyed(file, retention_days=400, today=dt.date(2026, 6, 1))
    assert kept.snapshot("p", scope="engagement").lines == 3
    pruned = _keyed(file, retention_days=30, today=dt.date(2026, 6, 1))
    assert pruned.snapshot("p", scope="engagement").lines == 0


def test_a_version_one_file_still_counts(tmp_path: Path) -> None:
    file = tmp_path / "exposure.json"
    legacy = ExposureAccount(100, path=file)
    legacy.record("s", "p", _slice("a.py", 1, 4))
    legacy.save()
    data = json.loads(file.read_text(encoding="utf-8"))  # the v2 body, rewritten as v1 below
    v1 = {
        "schema_version": 1,
        "pepper": data["pepper"],
        "data": {
            prov: {scan: rec["files"] for scan, rec in scans.items()}
            for prov, scans in data["data"].items()
        },
    }
    file.write_text(json.dumps(v1), encoding="utf-8")
    again = ExposureAccount(100, path=file)
    again.record("s", "p", _slice("a.py", 1, 4))
    assert again.snapshot("p", scope="engagement").lines == 4  # same pepper: no double count
    keyed = _keyed(file)
    assert keyed.snapshot("p", scope="engagement").lines == 4  # read, never lost


def test_attestation_rows_name_unit_and_fractions() -> None:
    account = ExposureAccount(100, unit="symbol", denominators=DENOMS)
    account.record("s", "p", _slice("a.py", 1, 5), [("a.py", "f")])
    rows = dict(account.attestation_rows("p", "s"))
    assert rows["exposure_unit"] == "symbol"
    assert rows["exposure_scan_pct"] == "5.00"
    assert rows["exposure_symbols"] == "1/20"
    assert rows["exposure_lines"] == "5/100"
    assert "vendored" in rows["exposure_excludes"]
