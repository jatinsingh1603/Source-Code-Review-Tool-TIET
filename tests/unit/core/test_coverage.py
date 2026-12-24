"""The report and the command line say what a scan did not look at (E06-03, E17-01, E31)."""

from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.core.coverage import coverage_notes, warning_notes
from tests.support.factories import make_summary


def _settings(**sections: Any) -> Settings:
    return Settings.model_validate(sections)


def test_a_complete_scan_adds_no_limitation() -> None:
    assert coverage_notes(make_summary(), Settings()) == ()
    assert coverage_notes(None, None) == ()


def test_languages_nothing_looked_at_are_named_with_their_files() -> None:
    summary = make_summary(files_without_rules=(("Rust", 12), ("shell", 3)))
    (note,) = warning_notes(summary, Settings())
    assert "Rust (12), Shell (3)" in note
    assert "means nothing" in note


def test_languages_without_data_flow_analysis_are_named() -> None:
    (note,) = warning_notes(make_summary(files_without_taint=(("kotlin", 4),)), Settings())
    assert "Kotlin (4)" in note and "pattern rules only" in note


def test_files_over_a_limit_are_a_warning_and_files_left_out_by_choice_are_not() -> None:
    summary = make_summary(files_left_out=(("excluded", 5), ("not_parsed", 1), ("too_large", 2)))
    (warning,) = warning_notes(summary, Settings())
    assert "2 larger than the file size limit" in warning and "1 not parsed" in warning
    assert "excluded" not in warning
    _, by_choice = coverage_notes(summary, Settings())
    assert "5 excluded by scan.include, scan.exclude" in by_choice


def test_every_reason_the_ingest_stage_records_has_words() -> None:
    from codekavach.core.coverage import NARROWED, UNREAD  # noqa: PLC0415
    from codekavach.ingest.limits import SkipReason  # noqa: PLC0415

    classified = {"generated", "minified", "vendored"}  # attributes of a file, never a skip
    assert {reason.value for reason in SkipReason} - classified <= {*UNREAD, *NARROWED}


@pytest.mark.parametrize(
    ("engines", "expected"),
    [
        (
            {"disabled": ["semgrep-ce", "gosec"]},
            "switched off these external engines: gosec, semgr",
        ),
        ({"options": {"gosec": {"enabled": False}}}, "switched off these external engines: gosec."),
        ({"enabled": ["gosec"]}, "limited the external engines to: gosec."),
    ],
)
def test_engines_the_configuration_switched_off_are_named(
    engines: dict[str, Any], expected: str
) -> None:
    (note,) = warning_notes(make_summary(), _settings(engines=engines))
    assert expected in note


def test_an_engine_its_options_switch_back_on_is_not_named() -> None:
    engines = {"disabled": ["gosec"], "options": {"gosec": {"enabled": True}}}
    assert warning_notes(make_summary(), _settings(engines=engines)) == ()


def test_native_analysers_and_stages_switched_off_are_named() -> None:
    settings = _settings(
        engines={"native": {"taint": False, "rules": False, "sca": False}},
        scan={"skip_stages": ["analyse-iac"]},
    )
    taint, others, stages = warning_notes(make_summary(), settings)
    assert taint == "Data-flow (taint) analysis was switched off for this run."
    assert others == "Switched off for this run: pattern rules, dependency analysis."
    assert stages.endswith("skipped these stages: analyse-iac.")


def test_the_block_policy_is_stated_even_when_it_blocked_nothing() -> None:
    (note,) = coverage_notes(make_summary(taint_calls_blocked=0), None)
    assert "taint.unknown_callee = block" in note and " 0 call(s)" in note
    assert " 7 call(s)" in coverage_notes(make_summary(taint_calls_blocked=7), None)[0]


def test_functions_left_out_of_the_analysis_are_stated() -> None:
    (note,) = coverage_notes(make_summary(taint_functions_unsummarised=3), None)
    assert "left out 3 function(s)" in note and "taint.max_summarised_functions" in note


def test_functions_too_large_to_analyse_are_stated() -> None:
    (note,) = coverage_notes(make_summary(taint_functions_skipped=2), None)
    assert "did not look into 2 function(s)" in note and "taint.max_function_nodes" in note


def test_failed_analyses_come_first_and_are_named_in_words() -> None:
    failed = ("analyse-rules", "analyse-engines:bandit")
    first, *_ = coverage_notes(
        make_summary(analyses_failed=failed, files_without_rules=(("Rust", 1),)), Settings()
    )
    assert "the pattern rules; the engine bandit" in first
    assert "means nothing" in first
