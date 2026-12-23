"""A listed domain term inside a name of the code: the finding is reviewed and the term stays home.

A placeholder written inside a name (``harvest_<TERM:domain:1>``) is no longer code. The slice
could not be renamed, so the candidate was silently left out of the review.
"""

from pathlib import Path

import pytest

from codekavach.privacy.detect.terms import fold
from tests.integration.test_privacy_pipeline import PASSPHRASE_VARIABLE, Run, run_and_capture

SOURCE = """\
import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/silo")
def harvest_quota_for_silo():
    silo_name = request.args["silo_name"]
    label = "harvest quota of the season"
    connection = sqlite3.connect("db")
    rows = connection.execute(f"SELECT grain FROM silo WHERE n = '{silo_name}'")
    return str(rows.fetchall()) + label
"""
TERMS = ["quota", "silo_name", "harvest"]


@pytest.fixture(autouse=True)
def passphrase(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, "a synthetic passphrase for this test")


def review(tmp_path: Path, level: str, terms: list[str]) -> Run:
    root = tmp_path / "farm"
    root.mkdir()
    (root / ".git").mkdir()
    (root / "app.py").write_text(SOURCE, encoding="utf-8")
    return run_and_capture(
        root,
        overrides={
            "privacy": {"level": level, "domain_terms": terms},
            "llm": {"tasks": ["triage"]},
        },
    )


@pytest.mark.parametrize("level", ["L1", "L2", "L3"])
def test_the_finding_is_reviewed_and_no_term_is_sent(tmp_path: Path, level: str) -> None:
    run = review(tmp_path, level, TERMS)
    assert run.candidates
    assert {p.candidate_id for p in run.payloads} == {c.id for c in run.candidates}
    assert {v.candidate_id for v in run.verdicts} == {c.id for c in run.candidates}
    for payload in run.payloads:
        text = fold(payload.text.expose())
        assert not [term for term in TERMS if fold(term) in text]


@pytest.mark.parametrize("level", ["L2", "L3"])
def test_a_term_that_is_a_public_name_still_stays_home(tmp_path: Path, level: str) -> None:
    """``fetchall`` is not renamed, so nothing but the placeholder can hide it."""
    run = review(tmp_path, level, ["fetchall"])
    assert run.candidates
    assert all("fetchall" not in payload.text.expose() for payload in run.payloads)
