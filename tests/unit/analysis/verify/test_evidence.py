"""A dismissal counts only when what it rests on is in the code, on the path, and fits (#247)."""

import json
from pathlib import Path

import pytest

from codekavach.analysis.verify.evidence import names_in
from codekavach.core.models import Language, Location
from codekavach.core.models.check import PROBLEM_WORDS, RationaleProblem
from codekavach.core.pipeline import keys
from codekavach.privacy.restore.models import DroppedClaim
from tests.support.evidence_scan import Analysed, analysed
from tests.support.factories import make_candidate

CASES: list[tuple[str, str, str, str, RationaleProblem | None]] = [
    # the finding, the file, the name the model gives, the line it cites, what is wrong with it
    ("+ shown +", "app.py", "clean_sql", "html.escape(name)", "sanitiser_not_found"),
    ("+ shown +", "app.py", "clean_sql", "+ shown +", "sanitiser_not_found"),  # only a comment
    ("+ shown +", "app.py", "shlex.quote", "shlex.quote(name)", "sanitiser_off_path"),
    ("+ shown +", "app.py", "html.escape", "html.escape(name)", "sanitiser_wrong_kind"),
    ('"ls " + quoted', "app.py", "shlex.quote(folder)", "quoted = shlex.quote(folder)", None),
    ('"du " + folder', "app.py", "shlex.quote", "folder = shlex.quote", "sanitiser_off_path"),
    ('+ column + " FROM people', "app.py", "ALLOWED", "not in ALLOWED", None),
    ('+ column + " FROM towns', "app.py", "len", "len(verbose)", "sanitiser_off_path"),
    ("+ town +", "app.py", "refuse", "    refuse(town)", None),
    ("+ town +", "app.py", "isalnum", "value.isalnum()", None),  # inside the helper that is called
    ("+ street +", "app.py", "refuse", "refuse(street)", "sanitiser_off_path"),
    ("+ city +", "app.py", "shorten", "shorten(request", "sanitiser_unproven"),
    ("+ city +", "app.py", "shorten", "def shorten", "sanitiser_unproven"),
    ("nslookup", "web.js", "test", ".test(host)", None),
]


@pytest.mark.parametrize(("finding", "path", "name", "cited", "problem"), CASES)
def test_a_named_sanitiser_is_looked_up_followed_and_judged(  # noqa: PLR0917
    project: Analysed,
    finding: str,
    path: str,
    name: str,
    cited: str,
    problem: RationaleProblem | None,
) -> None:
    candidate = project.candidate(finding)
    check = project.check(candidate, sanitiser=(name, project.line(path, cited)))
    assert check.problem == problem
    assert check.rationale == ("supported" if problem is None else "unsupported")
    assert check.dismissal_set_aside is (problem is not None)
    assert check.sanitiser == name


def test_a_sanitiser_without_a_line_is_searched_in_the_code_that_was_shown(
    project: Analysed,
) -> None:
    candidate = project.candidate('"ls " + quoted')
    found = project.check(candidate, sanitiser=("quote", None))
    assert found.rationale == "supported"
    assert found.sanitiser_location == project.line("app.py", "quoted = shlex.quote(folder)")
    missing = project.check(candidate, sanitiser=("made_up_check", None))
    assert missing.problem == "sanitiser_not_found"


def test_a_name_the_model_was_not_shown_is_not_found(project: Analysed) -> None:
    candidate = project.candidate('"ls " + quoted')
    check = project.check(candidate, sanitiser=("", None))
    assert (check.rationale, check.problem) == ("unsupported", "sanitiser_not_found")


def test_cited_lines_have_to_be_lines_that_were_shown(project: Analysed) -> None:
    lost = (DroppedClaim(section="cited_lines", reason="unmappable_line"),)
    candidate = project.candidate("+ shown +")
    dismissed = project.check(candidate, cited=(), dropped=lost)
    assert dismissed.problem == "line_not_shown" and dismissed.dismissal_set_aside
    confirmed = project.check(candidate, vulnerable=True, cited=(), dropped=lost)
    assert confirmed.rationale == "unsupported" and not confirmed.dismissal_set_aside
    assert confirmed.rationale_text.startswith("Rationale not supported")
    # one lost line of two is a slip, not an invented rationale
    kept = project.check(candidate, vulnerable=True, dropped=lost)
    assert kept.rationale == "supported"


def test_the_line_of_the_sanitiser_has_to_be_shown_too(project: Analysed) -> None:
    lost = (DroppedClaim(section="sanitiser", reason="unmappable_line"),)
    check = project.check(
        project.candidate('"ls " + quoted'), sanitiser=("quote", None), dropped=lost
    )
    assert check.problem == "line_not_shown" and check.dismissal_set_aside


@pytest.mark.parametrize("vulnerable", [False, True])
def test_an_answer_that_names_nothing_is_not_checked(project: Analysed, vulnerable: bool) -> None:
    check = project.check(project.candidate("+ shown +"), vulnerable=vulnerable, cited=())
    assert (check.rationale, check.dismissal_set_aside) == ("not_checked", False)


def test_an_undecided_answer_rests_on_nothing(project: Analysed) -> None:
    check = project.check(project.candidate("+ shown +"), vulnerable=None)
    assert (check.rationale, check.problem) == ("not_checked", None)


def test_a_language_without_data_flow_is_checked_as_far_as_possible(project: Analysed) -> None:
    candidate = project.candidate("cleaned(name)")
    there = project.line("page.rb", "cleaned(")
    known = project.check(candidate, sanitiser=("cleaned", there))
    assert (known.rationale, known.dismissal_set_aside) == ("not_checked", False)
    unknown = project.check(candidate, sanitiser=("escapeshellarg", there))
    assert unknown.problem == "sanitiser_not_found" and unknown.dismissal_set_aside


def test_a_function_of_a_php_page_is_looked_up_in_the_flow(project: Analysed) -> None:
    there = project.line("page.php", "cleaned(")
    check = project.check(project.candidate("cleaned($name)"), sanitiser=("cleaned", there))
    assert check.problem == "sanitiser_unproven" and check.dismissal_set_aside


def test_a_function_that_nothing_describes_is_not_taken_for_a_sanitiser(project: Analysed) -> None:
    there = project.line("Dao.java", "escapeSql")
    check = project.check(project.candidate("escapeSql"), sanitiser=("escapeSql", there))
    assert check.problem == "sanitiser_unproven" and check.dismissal_set_aside


def test_a_flaw_that_is_no_data_flow_has_no_path_to_check(project: Analysed) -> None:
    candidate = project.candidate("hashlib.md5")
    check = project.check(candidate, sanitiser=("encode", project.line("app.py", ".encode()")))
    assert (check.rationale, check.dismissal_set_aside) == ("not_checked", False)


@pytest.mark.parametrize(
    ("said", "names"),
    [
        ("shlex.quote", ("quote",)),
        ("shlex.quote(name)", ("quote",)),
        ("Encoder::forHtml", ("forHtml",)),
        ("the ALLOWED set", ("the", "ALLOWED", "set")),
        ("!!", ()),
    ],
)
def test_the_name_is_read_from_what_the_model_wrote(said: str, names: tuple[str, ...]) -> None:
    assert names_in(said) == names


ROUTES = """\
from flask import Flask, jsonify, request

import ledger

app = Flask(__name__)


@app.route("/books/<book_id>/close", methods=["POST"])
def close_book(book_id):
    conn = ledger.connect()
    ledger.close(conn, book_id)
    return jsonify(status="closed")
"""


@pytest.mark.parametrize(
    ("cwe", "shown", "problem"),
    [
        (862, (1, 10), "operation_not_shown"),  # up to the connection: what is closed is missing
        (862, (1, 13), None),
        (311, (1, 10), "operation_not_shown"),
        (89, (1, 10), None),  # a query that is wrong is wrong on its own line
    ],
)
def test_nothing_missing_is_dismissed_by_who_did_not_see_the_operation(
    tmp_path: Path, cwe: int, shown: tuple[int, int], problem: str | None
) -> None:
    project = analysed(tmp_path, {"app.py": ROUTES})
    place = Location(path="app.py", start_line=9, end_line=9)
    candidate = make_candidate(
        locations=(place,), cwe=(cwe,), language=Language.PYTHON, taint_path=None
    )
    project.ctx.artefacts.put(keys.CANDIDATES, [candidate])
    check = project.check(candidate, shown=shown)
    assert (check.problem, check.dismissal_set_aside) == (problem, problem is not None)
    if problem is not None:
        assert check.sanitiser_location == project.line("app.py", "ledger.close(")
        assert "was not shown every step of the function" in check.rationale_text
    # a confirmation does not need the rest: the flaw is what the model did see
    assert project.check(candidate, vulnerable=True, shown=shown).problem is None


def test_the_dashboard_has_words_for_every_problem() -> None:
    root = Path(__file__).parents[4] / "ui" / "src"
    words = json.loads((root / "i18n" / "en-GB.json").read_text(encoding="utf-8"))
    note = (root / "components" / "EvidenceNote.tsx").read_text(encoding="utf-8")
    for problem in PROBLEM_WORDS:
        assert words[f"evidenceNote.{problem}"]
        assert f'{problem}: () => t("evidenceNote.{problem}")' in note
