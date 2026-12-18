"""The L4 fact extractor (E27-01)."""

import pytest

from codekavach.config import Settings
from codekavach.core.models import Language, Location, TaintPath
from codekavach.parsing import parse
from codekavach.privacy.ir.extract import FactExtractor
from codekavach.privacy.ir.render import render_facts
from codekavach.privacy.ir.schema import FactBundle, FactKind
from codekavach.privacy.ir.vocab import CLAMP
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist
from tests.support.factories import make_candidate
from tests.support.perf import assert_within_budget, measure

PATH = "app/payees.py"
FLASK = """\
from flask import Flask, request

app = Flask(__name__)


@app.route("/payees/rename")
@login_required
def rename_payee():
    new_label = request.args.get("label")
    if new_label is None:
        return "missing"
    statement = "UPDATE payee_book SET label = '" + new_label + "'"
    cursor_of_ledger.execute(statement)
    return "ok"
"""
PARAMETERISED = """\
def find_payee(conn, payee_ref):
    cur = conn.cursor()
    cur.execute("SELECT * FROM payee_book WHERE ref = %s", (payee_ref,))
    return cur.fetchone()
"""


def allowlists(language: Language) -> PublicAllowlist | None:
    return PublicAllowlist.bundled(language) if language is Language.PYTHON else None


EXTRACTOR = FactExtractor(allowlist_for=allowlists)


def at(line: int, path: str = PATH) -> Location:
    return Location(path=path, start_line=line, end_line=line)


def extract(text: str, sink: int, cwe: int = 89, *, path: TaintPath | None = None) -> FactBundle:
    parsed = parse(PATH, Language.PYTHON, text)
    candidate = make_candidate(
        cwe=(cwe,), locations=(at(sink),), language=Language.PYTHON, taint_path=path
    )
    return EXTRACTOR.extract(candidate, parsed=parsed, symbols=None, taint_path=path)


def values(bundle: FactBundle, kind: FactKind) -> list[str | None]:
    return [fact.value for fact in bundle.facts if fact.kind is kind]


def test_the_worked_flask_example() -> None:
    path = TaintPath.from_locations(at(9), at(13), via=(at(12),))
    bundle = extract(FLASK, 13, path=path)
    assert values(bundle, FactKind.SOURCE) == ["http_param"]
    assert values(bundle, FactKind.SINK) == ["sql_execute"]
    assert values(bundle, FactKind.SANITISER) == ["none"]
    assert values(bundle, FactKind.FRAMEWORK) == ["flask_route"]
    assert "sql_update" in values(bundle, FactKind.LITERAL_SHAPE)
    guards = {(f.value, f.position) for f in bundle.facts if f.kind is FactKind.GUARD}
    assert ("authentication_check", "after_source") in guards
    assert ("null_check", "between") in guards
    (path_fact,) = [f for f in bundle.facts if f.kind is FactKind.PATH]
    assert path_fact.attribute("path_length") == 2
    assert (path_fact.attribute("concat_count") or 0) >= 2


def test_a_private_callee_becomes_its_family_token() -> None:
    bundle = extract(FLASK, 13)
    (sink,) = [f for f in bundle.facts if f.kind is FactKind.SINK]
    assert sink.api == "db.execute"
    assert "cursor_of_ledger" not in render_facts(bundle)


def test_a_parameterised_query_is_recognised() -> None:
    bundle = extract(PARAMETERISED, 3)
    assert values(bundle, FactKind.SANITISER) == ["parameterised_query"]
    (source,) = [f for f in bundle.facts if f.kind is FactKind.SOURCE]
    assert source.attribute("param_index") == 1


def test_guard_and_type_facts_can_be_switched_off() -> None:
    quiet = FactExtractor(include_guard_facts=False, include_type_facts=False)
    parsed = parse(PATH, Language.PYTHON, FLASK)
    candidate = make_candidate(
        cwe=(89,), locations=(at(13),), language=Language.PYTHON, taint_path=None
    )
    bundle = quiet.extract(candidate, parsed=parsed, symbols=None, taint_path=None)
    kinds = {fact.kind for fact in bundle.facts}
    assert not kinds & {FactKind.GUARD, FactKind.CONTROL, FactKind.TYPE}


NOISY = """\
@login_required
def handler():
    a = request.args.get("q")
    if a is None:
        return "SELECT 1"
    if len(a) > MAX:
        return "INSERT INTO t VALUES (1)"
    if user.role == "x":
        return "UPDATE t SET a = 1"
    if record.owner != user:
        return "DELETE FROM t"
    if feature_flag("y"):
        return "https://example.invalid/x"
    try:
        b = "<p>hi</p>"
    except ValueError:
        b = "../x/y.txt"
    eval(a)
"""


def test_truncation_drops_types_then_guards_then_shapes() -> None:
    small = FactExtractor(max_facts=16)
    parsed = parse(PATH, Language.PYTHON, NOISY)
    path = TaintPath.from_locations(at(3), at(19))
    candidate = make_candidate(
        cwe=(95,), locations=(at(19),), language=Language.PYTHON, taint_path=path
    )
    full = EXTRACTOR.extract(candidate, parsed=parsed, symbols=None, taint_path=path)
    assert len(full.facts) > 16
    assert not full.truncated
    bundle = small.extract(candidate, parsed=parsed, symbols=None, taint_path=path)
    assert bundle.truncated
    assert len(bundle.facts) == 16
    kinds = [fact.kind for fact in bundle.facts]
    must = {FactKind.SOURCE, FactKind.SINK, FactKind.SANITISER, FactKind.PATH, FactKind.FRAMEWORK}
    assert must <= set(kinds)
    assert FactKind.TYPE not in kinds
    if {FactKind.GUARD, FactKind.CONTROL} & set(kinds):  # shapes go only after every guard
        shapes = values(full, FactKind.LITERAL_SHAPE)
        assert values(bundle, FactKind.LITERAL_SHAPE) == shapes
    assert "truncated: yes" in render_facts(bundle)


def test_counts_are_clamped_and_recorded() -> None:
    concat = "def handler(a):\n    eval(" + " + ".join(["'x'"] * 40) + " + a)\n"
    parsed = parse(PATH, Language.PYTHON, concat)
    candidate = make_candidate(
        cwe=(95,), locations=(at(2),), language=Language.PYTHON, taint_path=None
    )
    bundle = EXTRACTOR.extract(candidate, parsed=parsed, symbols=None, taint_path=None)
    (path_fact,) = [f for f in bundle.facts if f.kind is FactKind.PATH]
    assert path_fact.attribute("concat_count") == CLAMP
    assert path_fact.clamped


def test_the_index_is_kept_apart_from_the_bundle() -> None:
    parsed = parse(PATH, Language.PYTHON, FLASK)
    candidate = make_candidate(
        cwe=(89,), locations=(at(13),), language=Language.PYTHON, taint_path=None
    )
    bundle, index = EXTRACTOR.extract_with_index(
        candidate, parsed=parsed, symbols=None, taint_path=None
    )
    assert index.bundle_hash == bundle.bundle_hash()
    sink = next(f for f in bundle.facts if f.kind is FactKind.SINK)
    assert index.location(sink.id) == at(13)
    assert PATH not in render_facts(bundle)
    assert PATH not in bundle.model_dump_json()


def test_settings_configure_the_extractor() -> None:
    settings = Settings.model_validate({"privacy": {"ir": {"max_facts": 16}}})
    extractor = FactExtractor.from_settings(settings)
    parsed = parse(PATH, Language.PYTHON, FLASK)
    candidate = make_candidate(
        cwe=(89,), locations=(at(13),), language=Language.PYTHON, taint_path=None
    )
    assert extractor.extract(candidate, parsed=parsed, symbols=None, taint_path=None).facts


@pytest.mark.perf
def test_extraction_stays_within_five_milliseconds() -> None:
    parsed = parse(PATH, Language.PYTHON, FLASK)
    candidate = make_candidate(
        cwe=(89,), locations=(at(13),), language=Language.PYTHON, taint_path=None
    )
    measured = measure(
        lambda: EXTRACTOR.extract(candidate, parsed=parsed, symbols=None, taint_path=None),
        repeat=20,
    )
    assert_within_budget(measured, 0.005, label="l4 extraction")
