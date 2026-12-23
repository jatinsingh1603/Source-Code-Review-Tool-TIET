"""The report says where data-flow analysis did not look (E17-01, E17-02)."""

from codekavach.config import Settings
from codekavach.report.model.build import LedgerSummary, _taint_gaps, _taint_limits
from tests.support.factories import make_summary


def _ledger(*languages: str) -> LedgerSummary:
    return LedgerSummary(files=tuple((f"f{n}", name, 1) for n, name in enumerate(languages)))


def test_languages_without_a_lowering_are_named_once_each() -> None:
    notes = _taint_gaps(_ledger("java", "python", "java", "kotlin", "yaml"), Settings())
    assert [note.split()[5] for note in notes] == ["java", "kotlin"]


def test_analysed_languages_add_no_limitation() -> None:
    assert _taint_gaps(_ledger("python", "typescript", "javascript"), Settings()) == ()


def test_switched_off_taint_is_stated() -> None:
    settings = Settings.model_validate({"engines": {"native": {"taint": False}}})
    (note,) = _taint_gaps(_ledger("java"), settings)
    assert "switched off" in note


def test_the_block_policy_is_stated_even_when_it_blocked_nothing() -> None:
    (note,) = _taint_limits(make_summary(taint_calls_blocked=0))
    assert "taint.unknown_callee = block" in note and " 0 call(s)" in note
    assert " 7 call(s)" in _taint_limits(make_summary(taint_calls_blocked=7))[0]


def test_functions_left_out_of_the_analysis_are_stated() -> None:
    (note,) = _taint_limits(make_summary(taint_functions_unsummarised=3))
    assert "left out 3 function(s)" in note and "taint.max_summarised_functions" in note


def test_functions_too_large_to_analyse_are_stated() -> None:
    (note,) = _taint_limits(make_summary(taint_functions_skipped=2))
    assert "did not look into 2 function(s)" in note and "taint.max_function_nodes" in note


def test_a_complete_analysis_adds_no_limitation() -> None:
    assert _taint_limits(make_summary()) == ()
    assert _taint_limits(None) == ()
