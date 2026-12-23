"""Callers, type cuts and joined slices of the context loop (E23-03)."""

from collections.abc import Mapping

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codekavach.config import Settings
from codekavach.core.models import ContextKind, ContextRequest, SegmentRole, SliceStrategy
from codekavach.privacy.slicing.base import SlicingError
from codekavach.privacy.slicing.budget import SliceBudget
from codekavach.privacy.slicing.context import (
    AggregationBudget,
    ContextOutcome,
    ContextRefusal,
    ContextResolver,
)
from codekavach.privacy.slicing.expand import MAX_CALLERS, caller_sites, merge_slices
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.metrics import ScanDisclosure
from codekavach.privacy.slicing.select import StrategySelector
from codekavach.privacy.slicing.strategies.enclosing import EnclosingFunctionStrategy
from tests.support.slicing import candidate_at, make_index, slice_text

DB = """\
def run_query(cursor, wanted):
    cursor.execute("SELECT * FROM t WHERE id = " + wanted)
    return cursor.fetchone()
"""
SOURCES = {
    "app/db.py": DB,
    "app/jobs.py": """\
from app.db import run_query


def nightly(cursor, rows):
    total = 0
    for row in rows:
        total += 1
    run_query(cursor, "7")
    return total
""",
    "app/routes.py": """\
from flask import Blueprint
from app.db import run_query as query

pages = Blueprint("pages", __name__)


@pages.route("/account")
def account_page(request, cursor):
    banner = "welcome"
    print(banner)
    wanted = request.args["id"]
    return query(cursor, wanted)
""",
}
TYPES = {
    "app/views.py": """\
from app.models import Account


def show(cursor, account: Account):
    cursor.execute("SELECT * FROM t WHERE id = " + account.reference)
""",
    "app/models.py": '''\
class Account:
    """A client's account."""

    reference: str
    limit = 10

    def __init__(self, reference):
        self.reference = str(int(reference))

    def close(self):
        self.closed = True
''',
}
TS = {
    "src/view.ts": """\
export function show(db: any, account: Account) {
  db.query("SELECT * FROM t WHERE id = " + account.reference);
}

export interface Account {
  reference: string;
  limit: number;
}

export type Pair = [string, string];
""",
}


class Names:
    """Every stand-in name stands for itself."""

    def resolve_symbol(self, pseudonym: str) -> str | None:
        return pseudonym


def ask(
    sources: Mapping[str, str],
    path: str,
    line: int,
    kind: ContextKind,
    symbol: str,
    **index: object,
) -> tuple[ContextOutcome, ParseIndex]:
    parsed = make_index(sources, call_graph=True, **index)  # type: ignore[arg-type]
    resolver = ContextResolver(
        candidate=candidate_at(path, line),
        index=parsed,
        disclosure=ScanDisclosure.for_index(parsed),
        settings=Settings(),
    )
    wanted = ContextRequest(kind=kind, symbol=symbol, reason="needed")
    outcome = resolver.cut(wanted, vault=Names(), budget=AggregationBudget(100.0))
    return outcome, parsed


def test_a_caller_request_returns_the_route_handler_first_cut_around_the_call() -> None:
    outcome, _ = ask(SOURCES, "app/db.py", 2, ContextKind.CALLER, "run_query")
    assert outcome.slice is not None
    text = slice_text(outcome.slice)
    assert outcome.slice.files == ("app/jobs.py", "app/routes.py")
    primary = next(s for s in outcome.slice.segments if s.role is SegmentRole.PRIMARY)
    assert primary.path == "app/routes.py"
    assert 'wanted = request.args["id"]' in text and "query(cursor, wanted)" in text
    # the caller's unrelated statements are not disclosed
    assert "banner" not in text and "total += 1" not in text


def test_a_caller_request_about_a_variable_means_the_reported_function() -> None:
    outcome, _ = ask(SOURCES, "app/db.py", 2, ContextKind.CALLER, "wanted")
    assert outcome.slice is not None and "app/routes.py" in outcome.slice.files


def test_thirty_callers_are_capped() -> None:
    callers = {
        f"app/job_{n:02}.py": (
            f"from app.db import run_query\n\n\ndef job_{n:02}(cursor):\n"
            f'    return run_query(cursor, "{n}")\n'
        )
        for n in range(30)
    }
    outcome, parsed = ask(
        {"app/db.py": DB, **callers}, "app/db.py", 2, ContextKind.CALLER, "run_query"
    )
    assert outcome.slice is not None and len(outcome.slice.files) == MAX_CALLERS
    (function,) = [
        f for f in parsed.function_ranges_of("app/db.py") if f.symbol_name == "run_query"
    ]
    found = caller_sites(parsed, "app/db.py", function)
    assert (len(found.sites), found.found, found.withheld) == (MAX_CALLERS, 30, 0)


def test_a_caller_in_a_file_that_may_not_be_sent_is_refused() -> None:
    withheld = lambda path: path in {"app/routes.py", "app/jobs.py"}  # noqa: E731
    outcome, _ = ask(SOURCES, "app/db.py", 2, ContextKind.CALLER, "run_query", never_send=withheld)
    assert outcome.refusal is ContextRefusal.DEFINITION_EXCLUDED


def test_one_withheld_caller_does_not_hide_the_other_and_is_not_shown() -> None:
    outcome, _ = ask(
        SOURCES,
        "app/db.py",
        2,
        ContextKind.CALLER,
        "run_query",
        never_send=lambda path: path == "app/routes.py",
    )
    assert outcome.slice is not None and outcome.slice.files == ("app/jobs.py",)


def test_a_function_nobody_calls_has_no_caller() -> None:
    outcome, _ = ask({"app/db.py": DB}, "app/db.py", 2, ContextKind.CALLER, "run_query")
    assert outcome.refusal is ContextRefusal.DEFINITION_NOT_FOUND


@pytest.mark.parametrize("kind", [ContextKind.TYPE_DEFINITION, ContextKind.CALLEE_BODY])
def test_a_class_is_cut_to_its_fields_and_method_signatures(kind: ContextKind) -> None:
    outcome, _ = ask(TYPES, "app/views.py", 5, kind, "Account")
    assert outcome.slice is not None
    code = "\n".join(s.text.expose() for s in outcome.slice.segments)
    assert "class Account:" in code and "reference: str" in code and "limit = 10" in code
    text = slice_text(outcome.slice)
    assert "str(int(reference))" not in text and "self.closed" not in text
    assert "def close(" in text  # as a stub
    assert {stub.symbol for stub in outcome.slice.stubs} == {"Account.__init__", "Account.close"}


@pytest.mark.parametrize(("name", "shown"), [("Account", "limit: number"), ("Pair", "[string")])
def test_a_typescript_type_is_shown_whole(name: str, shown: str) -> None:
    outcome, _ = ask(TS, "src/view.ts", 2, ContextKind.TYPE_DEFINITION, name)
    assert outcome.slice is not None and shown in slice_text(outcome.slice)
    assert "db.query" not in slice_text(outcome.slice)


def test_a_configuration_value_is_refused_with_its_reason() -> None:
    outcome, _ = ask(TYPES, "app/views.py", 5, ContextKind.CONFIG_VALUE, "Account")
    assert outcome.refusal is ContextRefusal.KIND_NOT_SUPPORTED


def test_a_joined_slice_has_one_primary_and_drops_the_stub_it_now_shows() -> None:
    sources = {
        "app/a.py": (
            "from app.b import tidy_account\n\n\ndef show(cursor, wanted):\n"
            "    checked = tidy_account(wanted)\n    cursor.execute('SELECT ' + checked)\n"
        ),
        "app/b.py": "def tidy_account(wanted):\n    return str(int(wanted))\n",
    }
    parsed = make_index(sources)
    candidate = candidate_at("app/a.py", 6)
    build = StrategySelector(ceiling=SliceStrategy.ENCLOSING_FUNCTION).build
    base = build(candidate, parsed, budget=SliceBudget(2048))
    extra = build(candidate_at("app/b.py", 2), parsed, budget=SliceBudget(2048))
    assert [stub.symbol for stub in base.stubs] == ["tidy_account"]
    joined = merge_slices(candidate, base, (extra,), parsed)
    assert joined.stubs == () and joined.files == ("app/a.py", "app/b.py")
    roles = [s.role for s in joined.segments]
    assert roles.count(SegmentRole.PRIMARY) == 1
    assert joined.id != base.id and joined.strategy is base.strategy
    assert merge_slices(candidate, joined, (extra,), parsed) == joined  # nothing new to add


def test_slices_of_two_languages_are_not_joined() -> None:
    parsed = make_index({**TS, "app/db.py": DB})
    build = EnclosingFunctionStrategy().build
    candidate = candidate_at("app/db.py", 2)
    base = build(candidate, parsed, budget=SliceBudget(2048))
    other = build(candidate_at("src/view.ts", 2), parsed, budget=SliceBudget(2048))
    with pytest.raises(SlicingError, match="unsupported_language"):
        merge_slices(candidate, base, (other,), parsed)


BODY = "".join(
    f"def step_{n}(given):\n    first = given + {n}\n    second = first * 2\n"
    "    return second\n\n\n"
    for n in range(6)
)


@settings(max_examples=60, deadline=None)
@given(st.lists(st.integers(0, 5), min_size=2, max_size=4))
def test_a_joined_slice_holds_exactly_the_lines_of_its_parts(picks: list[int]) -> None:
    parsed = make_index({"app/steps.py": BODY})
    candidate = candidate_at("app/steps.py", picks[0] * 6 + 2)
    build = EnclosingFunctionStrategy().build
    parts = [
        build(candidate_at("app/steps.py", n * 6 + 2), parsed, budget=SliceBudget(2048))
        for n in picks
    ]
    joined = merge_slices(candidate, parts[0], parts[1:], parsed)
    source = BODY.splitlines()
    shown: set[int] = set()
    for segment in joined.segments:
        lines = range(segment.region.start_line, segment.region.end_line + 1)
        assert not shown & set(lines)  # segments never overlap
        shown |= set(lines)
        assert segment.text.expose() == "\n".join(source[n - 1] for n in lines)
    wanted = {
        n
        for part in parts
        for s in part.segments
        for n in range(s.region.start_line, s.region.end_line + 1)
    }
    assert wanted <= shown and all(not source[n - 1].strip() for n in shown - wanted)


# --- callers outside the call graph's languages ---------------------------------------------------

JAVA = {
    "src/Ledger.java": """\
public class Ledger {
  public Object findPayee(java.sql.Connection link, String payee) throws Exception {
    return link.createStatement().executeQuery("SELECT * FROM t WHERE n = '" + payee + "'");
  }
}
""",
    "src/Batch.java": """\
public class Batch {
  public Object nightly(Ledger ledger, java.sql.Connection link) throws Exception {
    String unrelated = "tidy";
    return ledger.findPayee(link, "fixed");
  }
}
""",
    "src/Page.java": """\
public class Page {
  @GetMapping("/payee")
  public Object show(HttpServletRequest call, java.sql.Connection link) throws Exception {
    String wanted = call.getParameter("name");
    return new Ledger().findPayee(link, wanted);
  }
}
""",
}
GO = {
    "ledger.go": """\
package bank

import "database/sql"

func findPayee(db *sql.DB, payee string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM t WHERE n = '" + payee + "'")
}
""",
    "page.go": """\
package bank

import (
	"database/sql"
	"net/http"
)

func show(w http.ResponseWriter, call *http.Request, db *sql.DB) {
	wanted := call.URL.Query().Get("name")
	findPayee(db, wanted)
}
""",
}


@pytest.mark.parametrize(
    ("sources", "path", "line", "shown"),
    [
        (JAVA, "src/Ledger.java", 3, ["getParameter", "findPayee(link, wanted)"]),
        (GO, "ledger.go", 6, ["call.URL.Query()", "findPayee(db, wanted)"]),
    ],
    ids=["java", "go"],
)
def test_a_caller_is_found_in_a_language_without_a_call_graph(
    sources: dict[str, str], path: str, line: int, shown: list[str]
) -> None:
    outcome, _ = ask(sources, path, line, ContextKind.CALLER, "findPayee")
    assert outcome.slice is not None
    text = slice_text(outcome.slice)
    assert all(piece in text for piece in shown)
    assert "unrelated" not in text


def test_the_route_handler_comes_before_the_batch_job_in_java() -> None:
    parsed = make_index(JAVA)
    (function,) = parsed.function_ranges_of("src/Ledger.java")
    found = caller_sites(parsed, "src/Ledger.java", function, limit=1)
    assert found.found == 2 and [site.path for site in found.sites] == ["src/Page.java"]


def test_a_name_many_java_classes_define_has_no_caller() -> None:
    """``close()`` of one class says nothing about who calls another class's ``close()``."""
    other = "public class OtherN {\n  Object findPayee() { return null; }\n}\n"
    others = {f"src/Other{n}.java": other.replace("N", str(n)) for n in range(2)}
    outcome, _ = ask({**JAVA, **others}, "src/Ledger.java", 3, ContextKind.CALLER, "findPayee")
    assert outcome.refusal is ContextRefusal.DEFINITION_NOT_FOUND
