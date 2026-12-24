"""The call graph and the files rebuilt from what payloads share (#282)."""

import pytest

from codekavach.core.models import Language
from codekavach.eval.attackers import AttackInput, slice_stitching
from codekavach.eval.corpus import ScanFacts
from codekavach.eval.stitching import rebuild, score, simple_name
from tests.support.attackers import Names, piece
from tests.support.symbols import table_of

FIRST = "# file_1\ndef fn_1(param_1):\n    return fn_2(param_1) + len(param_1)\n"
SECOND = "# file_1\ndef fn_2(param_1):\n    return fn_3()\n"
THIRD = (
    "// file_2\nfunction fn_3() {\n  return fn_4();\n}\n"
    "const fn_5 = (param_1) => {\n  fn_1(1);\n};\n"
)
ORIGINALS = {"fn_1": "quote", "fn_2": "rate", "fn_3": "load", "fn_4": "open_book", "fn_5": "show"}
FILES = {"desk.py": ["quote", "rate"], "book.js": ["load", "open_book", "show"]}
EDGES = [("quote", "rate"), ("rate", "load"), ("load", "open_book"), ("show", "load")]


def is_fn(name: str) -> bool:
    return name.startswith("fn_")


def test_one_name_per_scan_joins_the_payloads() -> None:
    found = rebuild([FIRST, SECOND, THIRD], is_fn, labels=True)
    assert found.edges == {
        ("fn_1", "fn_2"), ("fn_2", "fn_3"), ("fn_3", "fn_4"), ("fn_5", "fn_1"),
    }  # fmt: skip
    result = score(found, ORIGINALS, EDGES, FILES)
    # Three of four said are true (show calls load, not quote), three of four true are said.
    assert result["call_edges"]["precision"] == result["call_edges"]["recall"] == 0.75
    # file_1 has quote and rate, file_2 load and show; open_book is called and not defined.
    assert (result["file_groups"]["right"], result["file_groups"]["true"]) == (2, 4)
    assert result["file_groups"]["precision"] == 1.0
    assert result["largest_component_share"] == 1.0


def test_fresh_names_per_request_join_nothing() -> None:
    """The same three payloads; each request numbers its functions anew."""
    renamed = [
        FIRST,
        SECOND.replace("fn_2", "fn_12").replace("fn_3", "fn_13").replace("file_1", "file_11"),
        THIRD.replace("fn_", "fn_2").replace("file_2", "file_22"),
    ]
    originals = {
        **ORIGINALS, "fn_12": "rate", "fn_13": "load", "fn_23": "load", "fn_24": "open_book",
        "fn_25": "show", "fn_21": "quote",
    }  # fmt: skip
    found = rebuild(renamed, is_fn, labels=True)
    result = score(found, originals, EDGES, FILES)
    joined = score(rebuild([FIRST, SECOND, THIRD], is_fn, labels=True), ORIGINALS, EDGES, FILES)
    assert result["largest_component_share"] == 0.4 < joined["largest_component_share"]
    assert result["file_groups"]["recall"] < joined["file_groups"]["recall"]


def test_a_call_said_under_two_names_is_right_once() -> None:
    twice = [FIRST, FIRST.replace("fn_1", "fn_11").replace("fn_2", "fn_12")]
    found = rebuild(twice, is_fn, labels=True)
    result = score(found, {**ORIGINALS, "fn_11": "quote", "fn_12": "rate"}, EDGES, FILES)
    assert (result["call_edges"]["said"], result["call_edges"]["right"]) == (2, 1)


@pytest.mark.parametrize(
    "text",
    [
        "func (s *cls_1) fn_1(param_1 int) int {\n\treturn fn_2(param_1)\n}\n",
        "  public static int fn_1(int param_1) {\n    if (x) { return fn_2(param_1); }\n  }\n",
        "  fn_1(param_1) {\n    while (fn_2(param_1)) {}\n  }\n",
        "export async function fn_1(param_1) {\n  await fn_2(param_1);\n}\n",
        "fun fn_1(param_1: Int): Int {\n  return fn_2(param_1)\n}\n",
    ],
)
def test_a_call_is_found_in_other_languages(text: str) -> None:
    assert rebuild([text], is_fn, labels=True).edges == {("fn_1", "fn_2")}


def test_nothing_said_is_a_recall_of_zero_and_no_precision() -> None:
    result = score(rebuild([], is_fn, labels=True), {}, EDGES, FILES)
    assert result["call_edges"]["precision"] is None and result["call_edges"]["recall"] == 0.0
    assert result["largest_component_share"] == 0.0
    assert score(rebuild([], is_fn, labels=True), {}, [], {})["file_groups"]["recall"] is None


def test_the_attack_uses_the_symbols_and_the_calls_of_the_scan() -> None:
    source = "def quote(x):\n    return rate(x)\n\n\ndef rate(x):\n    return x\n"
    _, table = table_of(Language.PYTHON, source)
    facts = ScanFacts({"desk.py": table}, {"desk.py": 6}, frozenset({("desk.quote", "desk.rate")}))
    hidden = [
        piece(FIRST, ("desk.py", 1, 2)),
        piece("# file_1\ndef fn_2(x): ...", ("desk.py", 5, 6)),
    ]
    result = slice_stitching(AttackInput("L3", hidden, facts, judge=Names(ORIGINALS)))
    assert result["graph"]["call_edges"]["recall"] == 1.0
    assert result["graph"]["largest_component_share"] == 1.0
    # Without the names of the scan the graph cannot be checked, and is not reported as zero.
    assert slice_stitching(AttackInput("L3", hidden, facts))["graph"] is None
    clear = slice_stitching(AttackInput("L1", [piece(source, ("desk.py", 1, 6))], facts))
    assert clear["graph"]["call_edges"]["f1"] == 1.0
    assert simple_name("app.Desk.rate") == simple_name("Desk#rate") == "rate"
