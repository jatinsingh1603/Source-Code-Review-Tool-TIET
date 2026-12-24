"""The whole-file unit of levels L1 and L2 (E25-02): whole files, and the budget fallback."""

import pytest

from codekavach.config import Settings
from codekavach.core.models import CodeSlice, PrivacyLevel, SegmentRole, SliceStrategy
from codekavach.privacy.levels import plan_for
from codekavach.privacy.slicing.assemble import assemble, numbered_labels
from codekavach.privacy.slicing.base import SlicingError
from codekavach.privacy.slicing.budget import LINE_RESERVE, SliceBudget, estimate
from codekavach.privacy.slicing.select import UNIT_CHAIN, StrategySelector
from codekavach.privacy.slicing.strategies.wholefile import WholeFileStrategy
from tests.support.slicing import candidate_at, make_index

BIG = SliceBudget(100_000)
SERVICE = '''"""Accounts."""

import os


def helper(value):
    # normalise the value before it is used
    return value.strip()


def accrue(db, account_id):
    cursor = db.cursor()
    cursor.execute("SELECT * FROM t WHERE id = '%s'" % account_id)
    return cursor.fetchone()
'''
OTHER = "def unused():\n    return 1\n"


def test_the_whole_file_is_one_primary_segment() -> None:
    index = make_index({"svc.py": SERVICE, "other.py": OTHER})
    slice_ = WholeFileStrategy().build(candidate_at("svc.py", 13), index, budget=BIG)
    assert slice_.strategy is SliceStrategy.WHOLE_FILE
    assert len(slice_.segments) == 1
    segment = slice_.segments[0]
    assert segment.role is SegmentRole.PRIMARY
    assert segment.text.expose() == SERVICE.strip("\n")
    assert "# normalise the value" in segment.text.expose()
    assert not slice_.truncated


def test_every_file_of_the_candidate_is_taken_once() -> None:
    index = make_index({"svc.py": SERVICE, "other.py": OTHER})
    candidate = candidate_at("svc.py", 13, ("other.py", 2), ("svc.py", 7))
    slice_ = WholeFileStrategy().build(candidate, index, budget=BIG)
    assert [s.path for s in slice_.segments] == ["svc.py", "other.py"]
    assert [s.role for s in slice_.segments] == [SegmentRole.PRIMARY, SegmentRole.CONTEXT]


def test_a_file_over_the_budget_is_refused_as_curable() -> None:
    index = make_index({"svc.py": SERVICE})
    with pytest.raises(SlicingError) as refused:
        WholeFileStrategy().build(candidate_at("svc.py", 13), index, budget=SliceBudget(40))
    assert refused.value.reason == "over_budget"


def test_never_send_is_refused_at_once() -> None:
    index = make_index({"svc.py": SERVICE}, never_send=lambda path: path == "svc.py")
    with pytest.raises(SlicingError) as refused:
        WholeFileStrategy().build(candidate_at("svc.py", 13), index, budget=BIG)
    assert refused.value.reason != "over_budget"


def test_l1_and_l2_select_the_whole_file_and_fall_back_with_a_reason() -> None:
    for level in (PrivacyLevel.L1, PrivacyLevel.L2):
        assert plan_for(level).strategy_ceiling is SliceStrategy.WHOLE_FILE
    assert plan_for(PrivacyLevel.L3).strategy_ceiling is None
    assert UNIT_CHAIN[0] is SliceStrategy.WHOLE_FILE
    index = make_index({"svc.py": SERVICE})
    selector = StrategySelector(ceiling=SliceStrategy.WHOLE_FILE)
    whole = selector.build(candidate_at("svc.py", 13), index, budget=BIG)
    assert whole.strategy is SliceStrategy.WHOLE_FILE
    assert whole.fallback_reason is None
    small = selector.build(candidate_at("svc.py", 13), index, budget=SliceBudget(60))
    assert small.strategy is not SliceStrategy.WHOLE_FILE
    assert small.fallback_reason == "over_budget"
    assert "helper" not in "".join(s.text.expose() for s in small.segments)


def test_the_whole_file_is_deterministic() -> None:
    index = make_index({"svc.py": SERVICE})
    first = WholeFileStrategy().build(candidate_at("svc.py", 13), index, budget=BIG)
    second = WholeFileStrategy().build(candidate_at("svc.py", 13), index, budget=BIG)
    assert first == second


def text_of(slice_: CodeSlice) -> str:
    labels = numbered_labels(sorted({s.path for s in slice_.segments}))
    return assemble(slice_.segments, slice_.stubs, language=slice_.language, labels=labels)


def test_a_file_with_too_many_lines_falls_back_to_the_function() -> None:
    """A payload over ``max_payload_lines`` is not sent, so a long file would get no review."""
    long = "\n".join(f"A{number} = {number}" for number in range(100)) + "\n\n\n" + SERVICE
    at = long[: long.index("cursor.execute")].count("\n") + 1
    index = make_index({"svc.py": long})
    selector = StrategySelector(ceiling=SliceStrategy.WHOLE_FILE)
    lines = len(long.strip("\n").splitlines()) + 1  # and the label of the file
    whole = selector.build(candidate_at("svc.py", at), index, budget=SliceBudget(100_000, lines))
    assert whole.strategy is SliceStrategy.WHOLE_FILE
    cut = selector.build(candidate_at("svc.py", at), index, budget=SliceBudget(100_000, lines - 1))
    assert cut.strategy is SliceStrategy.ENCLOSING_FUNCTION
    assert cut.fallback_reason == "over_budget"
    assert "def accrue" in text_of(cut) and "A50" not in text_of(cut)


def test_a_function_with_too_many_lines_is_shortened_and_stubs_go_first() -> None:
    body = "".join(f"    step_{number}(value)\n" for number in range(200))
    calls = "".join(f"def step_{number}(x):\n    return x\n\n\n" for number in range(200))
    source = f"{calls}def work(db, value):\n    db.execute(value)\n{body}"
    at = source[: source.index("db.execute")].count("\n") + 1
    index = make_index({"svc.py": source})
    for ceiling in (SliceStrategy.WHOLE_FILE, SliceStrategy.TAINT_PATH):
        slice_ = StrategySelector(ceiling=ceiling).build(
            candidate_at("svc.py", at), index, budget=SliceBudget(100_000, 60)
        )
        text = text_of(slice_)
        assert len(text.splitlines()) <= 60 and "db.execute(value)" in text


def test_the_budget_of_a_scan_leaves_room_for_the_frame_of_the_payload() -> None:
    settings = Settings()
    budget = SliceBudget.from_settings(settings, factor=4)
    assert budget.max_tokens == 4 * settings.privacy.slice.max_tokens
    assert budget.max_lines == settings.llm.defence.max_payload_lines - LINE_RESERVE
    few = Settings.model_validate({"llm": {"defence": {"max_payload_lines": 3}}})
    assert SliceBudget.from_settings(few).max_lines == 1
    text = "a\nb\nc"
    assert SliceBudget(100, 3).cost(text) == SliceBudget(100).cost(text) == estimate(text)
    assert SliceBudget(100, 2).cost(text) == 101
    with pytest.raises(ValueError, match="at least one line"):
        SliceBudget(100, 0)
