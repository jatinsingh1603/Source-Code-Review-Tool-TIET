"""The part a name plays, read from a finding, and the readers of a stand-in that carries one."""

import pytest

from codekavach.core.models import Language, Location, TaintPath, TaintRole, TaintStep
from codekavach.core.models.access import AccessMap, Endpoint, RouteGuard
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.parsing import parse
from codekavach.parsing.positions import LineIndex
from codekavach.privacy.pseudonymise.generator import (
    PseudonymGenerator,
    PseudonymKind,
    SecurityRole,
    hinted_in,
    without_roles,
)
from codekavach.privacy.pseudonymise.linkage import pseudonyms_in
from codekavach.privacy.pseudonymise.roles import hint_for, roles_of, verified_guards, with_roles
from tests.support.factories import make_candidate

SALT = ScanSalt.from_hex("11" * 32)
TAINTED, SANITISED, SINK_ARG = (
    SecurityRole.TAINTED,
    SecurityRole.SANITISED,
    SecurityRole.SINK_ARG,
)
SOURCE, PASSED, CLEANED, SINK = (
    TaintRole.SOURCE,
    TaintRole.PROPAGATOR,
    TaintRole.SANITISER,
    TaintRole.SINK,
)
EXTENSIONS = {
    Language.PYTHON: "py",
    Language.JAVASCRIPT: "js",
    Language.JAVA: "java",
    Language.GO: "go",
    Language.PHP: "php",
    Language.CSHARP: "cs",
}


def roles(
    language: Language,
    text: str,
    *steps: tuple[TaintRole, str, str],
    cwe: int = 89,
    guards: tuple[str, ...] = (),
) -> dict[str, SecurityRole]:
    """The roles of a finding whose path goes through the given pieces of ``text``."""
    path = f"app/a.{EXTENSIONS[language]}"
    file, index, data = parse(path, language, text), LineIndex.build(text), text.encode()

    def at(piece: str) -> Location:
        assert data.count(piece.encode()) == 1, piece
        start = data.index(piece.encode())
        return index.location(path, start, start + len(piece.encode()))

    path_steps = tuple(TaintStep(location=at(p), role=role, note=note) for role, p, note in steps)
    flow = TaintPath(steps=path_steps) if len(steps) > 1 else None
    where = path_steps[-1].location
    candidate = make_candidate(language=language, locations=(where,), cwe=(cwe,), taint_path=flow)
    return roles_of(candidate, lambda name: file if name == path else None, guards)


@pytest.mark.parametrize(
    ("language", "text", "source", "sink", "note"),
    [
        (
            Language.PYTHON,
            "raw = request.args['a']\nq = 'S' + raw\ndb.execute(q, other)\n",
            "request.args['a']",
            "db.execute(q, other)",
            "db.execute arg 0",
        ),
        (
            Language.JAVASCRIPT,
            "const raw = req.query.a;\nconst q = 'S' + raw;\ndb.query(q, other);\n",
            "req.query.a",
            "db.query(q, other)",
            "db.query arg 0",
        ),
        (
            Language.JAVA,
            'class A { void f() {\nString raw = r.getParameter("a");\nString q = "S" + raw;\n'
            "s.executeQuery(q, other);\n} }\n",
            'r.getParameter("a")',
            "s.executeQuery(q, other)",
            "s.executeQuery arg 0",
        ),
        (
            Language.GO,
            'package a\nfunc f() {\nraw := r.FormValue("a")\nq := "S" + raw\n'
            "db.Query(q, other)\n}\n",
            'r.FormValue("a")',
            "db.Query(q, other)",
            "db.Query arg 0",
        ),
        (
            Language.PHP,
            "<?php\n$raw = $_GET['a'];\n$q = 'S' . $raw;\nmysqli_query($q, $other);\n",
            "$_GET['a']",
            "mysqli_query($q, $other)",
            "mysqli_query arg 0",
        ),
        (
            Language.CSHARP,
            'class A { void F() {\nvar raw = Request.Query["a"];\nvar q = "S" + raw;\n'
            "db.Run(q, other);\n} }\n",
            'Request.Query["a"]',
            "db.Run(q, other)",
            "db.Run arg 0",
        ),
    ],
    ids=lambda value: value.value if isinstance(value, Language) else "",
)
def test_a_flow_marks_the_stored_source_and_the_argument_of_the_sink(
    language: Language, text: str, source: str, sink: str, note: str
) -> None:
    found = roles(language, text, (SOURCE, source, "source"), (SINK, sink, note))
    assert found == {"raw": TAINTED, "q": SINK_ARG}


def test_a_sink_names_no_function_receiver_or_member() -> None:
    text = "raw = request.args['a']\ndb.execute(build(raw, row.owner), limit)\n"
    found = roles(
        Language.PYTHON,
        text,
        (SOURCE, "request.args['a']", ""),
        (SINK, "db.execute(build(raw, row.owner), limit)", "db.execute arg 0"),
    )
    assert found == {"raw": SINK_ARG}


def test_a_value_handed_to_a_function_is_tainted_and_the_other_arguments_are_not() -> None:
    text = "raw = request.args['a']\nout = load(limit, raw)\nrun(out)\n"
    found = roles(
        Language.PYTHON,
        text,
        (SOURCE, "request.args['a']", ""),
        (PASSED, "load(limit, raw)", "call load arg 1"),
        (SINK, "run(out)", "run arg 0"),
    )
    assert found == {"raw": TAINTED, "out": SINK_ARG}


def test_the_result_of_a_sanitiser_is_sanitised_and_a_name_that_is_both_has_no_role() -> None:
    steps = (SINK, "run(1)", "run arg 0")
    text = "raw = request.args['a']\nsafe = quote(raw)\nrun(1)\n"
    source = (SOURCE, "request.args['a']", "")
    found = roles(Language.PYTHON, text, source, (CLEANED, "quote(raw)", ""), steps)
    assert found == {"raw": TAINTED, "safe": SANITISED}
    text = text.replace("safe", "raw")
    assert roles(Language.PYTHON, text, source, (CLEANED, "quote(raw)", ""), steps) == {}


def test_the_name_of_an_argument_or_of_a_member_carries_no_value() -> None:
    text = "raw = request.args['a']\nrun(load(key=raw, other=row.owner))\n"
    found = roles(
        Language.PYTHON,
        text,
        (SOURCE, "request.args['a']", ""),
        (SINK, "run(load(key=raw, other=row.owner))", "run arg 0"),
    )
    assert found == {"raw": SINK_ARG}
    text = 'class A { void F() {\nvar raw = Input("a");\ndb.Run(row.Owner + raw);\n} }\n'
    found = roles(
        Language.CSHARP,
        text,
        (SOURCE, 'Input("a")', ""),
        (SINK, "db.Run(row.Owner + raw)", "db.Run arg 0"),
    )
    assert found == {"raw": SINK_ARG}


def test_a_place_is_found_behind_characters_of_several_bytes() -> None:
    text = "raw = ('äöü', request.args['a'])[1]; q = raw\nrun('ß', q)\n"
    found = roles(
        Language.PYTHON,
        text,
        (SOURCE, "('äöü', request.args['a'])[1]", ""),
        (SINK, "run('ß', q)", "run arg 1"),
    )
    assert found == {"raw": TAINTED, "q": SINK_ARG}


@pytest.mark.parametrize("value", ["size(request.args['a'])", "request.args['a'] == 'b'"])
def test_a_variable_that_does_not_hold_the_value_itself_is_not_tainted(value: str) -> None:
    text = f"seen = {value}\nrun(1)\n"
    found = roles(
        Language.PYTHON, text, (SOURCE, "request.args['a']", ""), (SINK, "run(1)", "run arg 0")
    )
    assert found == {}


def test_a_place_that_is_no_whole_node_gives_no_role() -> None:
    text = "raw = request.args['a'] + 1\nrun(raw)\n"
    found = roles(
        Language.PYTHON, text, (SOURCE, "args['a'] +", ""), (SINK, "run(raw", "run arg 0")
    )
    assert found == {}


def test_a_built_in_credential_and_a_guard_are_marked() -> None:
    text = "secret = 'x'\n"
    credential = (SINK, "'x'", "")
    assert roles(Language.PYTHON, text, credential, cwe=798) == {"secret": SecurityRole.CRED}
    assert roles(Language.PYTHON, text, credential, guards=("check",)) == {
        "check": SecurityRole.AUTHZ
    }


def test_a_name_that_is_a_value_and_a_check_has_no_role() -> None:
    text = "check = request.args['a']\nrun(1)\n"
    steps = ((SOURCE, "request.args['a']", ""), (SINK, "run(1)", "run arg 0"))
    assert roles(Language.PYTHON, text, *steps, guards=("check",)) == {}


def test_only_a_check_that_was_read_is_a_guard() -> None:
    guards = tuple(
        RouteGuard(name=name, kind="decorator", status=status)  # type: ignore[arg-type]
        for name, status in (
            ("auth.checked", "verified"),
            ("listed", "library"),
            ("guessed", "unverified"),
        )
    )
    endpoint = Endpoint(
        method="GET",
        path="/a",
        handler="h",
        location=Location(path="a.py", start_line=1, end_line=1),
        framework="flask",
        group="app",
        guards=guards,
        protection="guarded",
    )
    assert verified_guards(AccessMap(endpoints=(endpoint,))) == {"checked"}


def test_a_role_belongs_to_a_function_or_to_a_value() -> None:
    known = {"check": SecurityRole.AUTHZ, "raw": TAINTED}
    assert hint_for(PseudonymKind.FN, "check", known) is SecurityRole.AUTHZ
    assert hint_for(PseudonymKind.VAR, "check", known) is SecurityRole.AUTHZ
    assert hint_for(PseudonymKind.FILE, "check", known) is None
    assert hint_for(PseudonymKind.FN, "raw", known) is None
    assert hint_for(PseudonymKind.PARAM, "raw", known) is TAINTED
    assert hint_for(PseudonymKind.CLS, "raw", known) is None


@pytest.mark.parametrize("on", [True, False])
def test_a_role_is_written_behind_every_use_and_never_into_a_placeholder(on: bool) -> None:
    generator = PseudonymGenerator(SALT, role_hints=on)
    token = generator.token(PseudonymKind.VAR, "raw")
    text = f"{token} = <TERM:var_1:1>\nx{token} + {token}_a + {token}\n"
    done = with_roles(text, generator.assignments(), generator, {"raw": TAINTED})
    shown = f"{token}_tainted" if on else token
    assert done == f"{shown} = <TERM:var_1:1>\nx{token} + {token}_a + {shown}\n"
    assert pseudonyms_in(done) == pseudonyms_in(text) == {token}, (
        "linkage counts the same names with and without roles"
    )


def test_only_a_role_that_the_payload_shows_is_taken_off() -> None:
    shown = hinted_in("var_3_tainted + fn_2")
    assert shown == {"var_3_tainted"}
    assert without_roles("VAR_3_TAINTED, var_4_tainted", shown) == "VAR_3, var_4_tainted"
    assert without_roles("var_3_admin") == "var_3_admin"
