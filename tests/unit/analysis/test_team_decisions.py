"""Functions the team declared a sanitiser or a guard, in the analyses (ADR-0047)."""

import json
from pathlib import Path
from typing import Any

import pytest

from codekavach.analysis.authz.stage import AnalyseAuthzStage
from codekavach.analysis.decisions import (
    MAX_FILE_BYTES,
    declared_on,
    read_decisions,
    with_folded_declarations,
    without_undeclared,
)
from codekavach.analysis.taint.stage import AnalyseTaintStage
from codekavach.config import Settings
from codekavach.core.models import Candidate
from codekavach.core.pipeline import keys
from tests.support.factories import make_candidate
from tests.support.taint_project import PACK, project_context

CLEAN = "dec_00000001"
GUARD = "dec_00000002"


def entry(identity: str = CLEAN, **changes: Any) -> dict[str, Any]:
    return {
        "id": identity,
        "kind": "sanitiser",
        "reason": "framework_protects",
        "cwe": 89,
        "function": "clean",
        "function_file": "safe.py",
        "author": "asha",
        "approver": "ravi",
        "approved_at": "2026-12-01T10:00:00Z",
        "expires": "2027-02-01",
        **changes,
    }


def written(path: Path, *entries: dict[str, Any]) -> Path:
    path.write_text(json.dumps({"schema_version": 1, "decisions": entries}), encoding="utf-8")
    return path


def candidates(
    tmp_path: Path, files: dict[str, str], *entries: dict[str, Any], state: Path | None = None
) -> list[Candidate]:
    file = written(tmp_path / "decisions.json", *entries)
    settings = Settings.model_validate({"gate": {"decisions_file": str(file)}})
    ctx = project_context(tmp_path / "project", files, state, settings)
    AnalyseTaintStage(packs=[PACK]).run(ctx)
    assert ctx.item_failures.snapshot() == ()
    return ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate).get(AnalyseTaintStage.name, [])


def marks(found: list[Candidate]) -> dict[int, frozenset[str]]:
    return {c.primary_location.start_line: declared_on(c) for c in found}


SAFE = """def clean(value):
    out = []
    for c in value:
        out.append(c)
    return "".join(out)
"""
HEAD = "import sqlite3\nfrom flask import request\nfrom safe import clean\n\n\n"


def app(*body: str) -> dict[str, str]:
    lines = "".join(f"    {line}\n" for line in body)
    text = f"{HEAD}@app.route('/a')\ndef a():\n    cur = sqlite3.connect('x').cursor()\n{lines}"
    return {"safe.py": SAFE, "app.py": f"{text}    return 'ok'\n"}


QUERY = "cur.execute('SELECT * FROM t WHERE n = ' + name)"


def test_a_flow_through_the_function_names_the_decision_and_stays(tmp_path: Path) -> None:
    through = app("name = clean(request.args['n'])", QUERY)
    without = candidates(tmp_path, through)
    named = candidates(tmp_path, through, entry())
    assert [c.fingerprint for c in named] == [c.fingerprint for c in without] != []
    assert marks(without) == {10: frozenset()}
    assert marks(named) == {10: frozenset({CLEAN})}


def test_a_flow_around_the_function_names_nothing(tmp_path: Path) -> None:
    around = app("name = clean(request.args['n'])", "other = name", QUERY.replace("name", "raw"))
    around["app.py"] = around["app.py"].replace("other = name", "raw = request.args['m']")
    assert marks(candidates(tmp_path, around, entry())) == {11: frozenset()}


@pytest.mark.parametrize("first", ["clean(request.args['n'])", "request.args['n']"])
def test_one_way_around_the_function_is_enough_to_name_nothing(tmp_path: Path, first: str) -> None:
    other = "request.args['n']" if first.startswith("clean") else "clean(request.args['n'])"
    branches = app(f"name = {first}", "if request.args['x']:", f"    name = {other}", QUERY)
    found = candidates(tmp_path, branches, entry())
    assert found
    assert set(marks(found).values()) == {frozenset()}


def test_a_decision_added_later_is_seen_by_the_same_cache(tmp_path: Path) -> None:
    state = tmp_path / "state"
    through = app("name = clean(request.args['n'])", QUERY)
    assert marks(candidates(tmp_path, through, state=state)) == {10: frozenset()}
    assert marks(candidates(tmp_path, through, entry(), state=state)) == {10: frozenset({CLEAN})}
    assert marks(candidates(tmp_path, through, state=state)) == {10: frozenset()}


@pytest.mark.parametrize("changes", [{"function_file": "app.py"}, {"function": "Clean"}])
def test_a_function_of_another_name_or_file_is_not_the_one(
    tmp_path: Path, changes: dict[str, Any]
) -> None:
    through = app("name = clean(request.args['n'])", QUERY)
    assert marks(candidates(tmp_path, through, entry(**changes))) == {10: frozenset()}


ROUTES = """from flask import Flask, request
from db import orders
from checks import check

app = Flask(__name__)


@app.route("/a/<number>", methods=["DELETE"])
def a(number):
    check(request)
    orders.delete(number)
    return "ok"


@app.route("/b/<number>", methods=["DELETE"])
def b(number):
    if number:
        check(request)
    orders.delete(number)
    return "ok"
"""


def test_a_guard_marks_only_a_route_that_always_passes_it(tmp_path: Path) -> None:
    guard = entry(GUARD, kind="guard", cwe=306, function="check", function_file="checks.py")
    file = written(tmp_path / "decisions.json", guard)
    settings = Settings.model_validate({"gate": {"decisions_file": str(file)}})
    files = {"app.py": ROUTES, "checks.py": "def check(request):\n    return request\n"}
    ctx = project_context(tmp_path / "project", files, None, settings).for_stage(
        AnalyseAuthzStage.name
    )
    AnalyseAuthzStage(packs=[PACK]).run(ctx)
    found = ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate).get(AnalyseAuthzStage.name, [])
    by_line = {c.primary_location.start_line: declared_on(c) for c in found}
    assert by_line == {9: frozenset({GUARD}), 16: frozenset()}


# Candidates of one flaw


def marked(engine: str, *ids: str) -> Candidate:
    properties = (("decision.declared", ",".join(ids)),) if ids else ()
    return make_candidate(engine=engine, properties=properties)


def test_two_reports_of_one_flaw_name_what_both_name() -> None:
    both = without_undeclared(marked("codekavach-taint", "a", "b"), marked("codekavach-taint", "b"))
    assert declared_on(both) == {"b"}
    assert declared_on(without_undeclared(marked("x", "a"), marked("x"))) == frozenset()


def test_the_kept_result_of_another_analyser_takes_the_decision_of_the_flows() -> None:
    kept = marked("codekavach-rules")
    flow, other = marked("codekavach-taint", "a"), marked("codekavach-taint")
    assert declared_on(with_folded_declarations(kept, [flow])) == {"a"}
    assert declared_on(with_folded_declarations(kept, [flow, other])) == frozenset()
    assert declared_on(with_folded_declarations(kept, [marked("bandit", "a")])) == frozenset()


# The file


@pytest.mark.parametrize(
    ("text", "said"),
    [
        (None, "cannot be read"),
        ("", "form of an export"),
        ("[" * 100_000, "form of an export"),
        ('{"schema_version": 2, "decisions": []}', "form of an export"),
        (json.dumps({"decisions": [entry(approver="asha")]}), "form of an export"),
        (" " * (MAX_FILE_BYTES + 1), "larger than 5 MB"),
    ],
)
def test_a_file_that_cannot_be_used_gives_no_decision_and_a_reason(
    tmp_path: Path, text: str | None, said: str
) -> None:
    path = tmp_path / "decisions.json"
    if text is not None:
        path.write_text(text, encoding="utf-8")
    found = read_decisions(path)
    assert found.items == ()
    assert found.problem is not None and said in found.problem
