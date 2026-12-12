"""The report says where data-flow analysis did not look (E17-01, E17-02)."""

from codekavach.config import Settings
from codekavach.report.model.build import LedgerSummary, _taint_gaps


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
