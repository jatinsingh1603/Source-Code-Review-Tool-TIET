"""The structure perturbations per language: what each changes, what it refuses, what it keeps.

Every sample has code off the candidate's path that qualifies for each perturbation, and the
path itself. The refusals are the cases in which a change could alter what the code means.
"""

from dataclasses import dataclass

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.models import (
    CodeRegion,
    CodeSlice,
    Language,
    LineMapEntry,
    RawCode,
    SliceSegment,
    SliceStrategy,
)
from codekavach.core.models.enums import SegmentRole
from codekavach.core.models.text import split_lines
from codekavach.parsing import REGISTRY
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.perturb import PERTURBATIONS, Perturbed, not_covered
from codekavach.privacy.pseudonymise.validate import bare_root
from tests.support.factories import CANDIDATE_ID, SLICE_ID

REORDER, ELIDE = "reorder_independent_statements", "elide_dead_context"
INLINE, OUTLINE = "inline_neutral_helpers", "outline_neutral_blocks"


@dataclass(frozen=True)
class Sample:
    """Context off the path, the path, and where a statement of the context stands."""

    context: str
    evidence: str
    stores: int  # the 1-based line of the first of three stores that nothing reads
    inlined: tuple[int, str] | None = None  # the line of the call and what it becomes
    outlined: tuple[str, str] | None = None


_JS_BODY = """function fn_2(param_2, param_3) {
  return param_2 + param_3 * 2;
}
function fn_3(param_4) {
  const var_1 = 5;
  let var_2 = "aa";
  const var_3 = true;
  const var_4 = fn_2(param_4, 1);
  return var_4;
}
"""
_JS_PATH = "function fn_1(param_1) {\n  const a = param_1;\n  return db.query(a);\n}\n"
_JS = Sample(
    _JS_BODY,
    _JS_PATH,
    5,
    (8, "  const var_4 = ((param_4) + (1) * 2);"),
    (
        '  const fn_4 = () => { const var_1 = 5; let var_2 = "aa"; const var_3 = true; };',
        "  fn_4();",
    ),
)
_TS = Sample(
    _JS_BODY.replace("(param_2, param_3)", "(param_2: number, param_3: number): number").replace(
        "const var_1 =", "const var_1: number ="
    ),
    _JS_PATH.replace("(param_1)", "(param_1: string)"),
    5,
    _JS.inlined,
    ("  const fn_4 = () => { const var_1: number = 5; let var_2 = \"aa\"; const var_3 = true; };",
     "  fn_4();"),
)  # fmt: skip
_JAVA = Sample(
    """class cls_1 {
  private static int fn_2(int param_2, int param_3) {
    return param_2 + param_3 * 2;
  }
  int fn_3(int param_4) {
    int var_1 = 5;
    final String var_2 = "aa";
    boolean var_3 = true;
    int var_4 = fn_2(param_4, 1);
    return var_4;
  }
}
""",
    """class cls_2 {
  ResultSet fn_1(String param_1) {
    String a = param_1;
    return db.executeQuery(a);
  }
}
""",
    6,
    (9, "    int var_4 = ((param_4) + (1) * 2);"),
    (
        '    Runnable fn_4 = () -> { int var_1 = 5; final String var_2 = "aa"; boolean var_3 = true; };',  # noqa: E501
        "    fn_4.run();",
    ),
)
_CSHARP = Sample(
    """class cls_1
{
  private static int fn_2(int param_2, int param_3)
  {
    return param_2 + param_3 * 2;
  }
  int fn_3(int param_4)
  {
    int var_1 = 5;
    var var_2 = "aa";
    bool var_3 = true;
    int var_4 = fn_2(param_4, 1);
    return var_4;
  }
}
""",
    """class cls_2 {
  object fn_1(string param_1) {
    var a = param_1;
    return db.Query(a);
  }
}
""",
    9,
    (12, "    int var_4 = ((param_4) + (1) * 2);"),
    ('    void fn_4() { int var_1 = 5; var var_2 = "aa"; bool var_3 = true; }', "    fn_4();"),
)
_GO = Sample(
    """package mod_1

func fn_2(param_2 int, param_3 int) int {
	return param_2 + param_3*2
}

func fn_3(param_4 int) int {
	var_1 := 5
	var_2 := "aa"
	var_3 := true
	var_4 := fn_2(param_4, 1)
	return var_4
}
""",
    "func fn_1(param_1 string) (*sql.Rows, error) {\n\ta := param_1\n\treturn db.Query(a)\n}\n",
    8,
    (11, "\tvar_4 := ((param_4) + (1)*2)"),
    ('\tfn_4 := func() { var_1 := 5; var_2 := "aa"; var_3 := true }', "\tfn_4()"),
)
_C = Sample(
    """int fn_3(int param_4) {
  int var_1 = 5;
  int var_2 = 7;
  double var_3 = 1.5;
  return param_4;
}
""",
    "int fn_1(char *param_1) {\n  int a = 1;\n  return system(param_1) + a;\n}\n",
    2,
)
SAMPLES = {
    Language.JAVASCRIPT: _JS,
    Language.TYPESCRIPT: _TS,
    Language.JAVA: _JAVA,
    Language.CSHARP: _CSHARP,
    Language.GO: _GO,
    Language.C: _C,
    Language.CPP: _C,
}
WITH_HELPERS = [language for language, sample in SAMPLES.items() if sample.inlined is not None]


def prepared(language: Language, context: str, evidence: str) -> tuple[Perturbed, CodeSlice]:
    n, m = context.count("\n"), evidence.count("\n")
    segments = (
        SliceSegment(
            path="a", region=CodeRegion(start_line=10, end_line=9 + n), text=RawCode(context)
        ),
        SliceSegment(
            path="b",
            region=CodeRegion(start_line=100, end_line=99 + m),
            text=RawCode(evidence),
            role=SegmentRole.PRIMARY,
        ),
    )
    slice_ = CodeSlice(
        id=SLICE_ID,
        candidate_id=CANDIDATE_ID,
        language=language,
        strategy=SliceStrategy.ENCLOSING_FUNCTION,
        segments=segments,
        token_estimate=64,
    )
    line_map = (
        LineMapEntry(payload_start_line=1, payload_end_line=n, segment_index=0, file_start_line=10),
        LineMapEntry(
            payload_start_line=n + 1,
            payload_end_line=n + m,
            segment_index=1,
            file_start_line=100,
        ),
    )
    return Perturbed(context + evidence, line_map), slice_


def run(
    names: str | tuple[str, ...], language: Language, context: str, evidence: str | None = None
) -> tuple[Perturbed, Perturbed]:
    path = SAMPLES[language].evidence if evidence is None else evidence
    before, slice_ = prepared(language, context, path)
    assert not bare_root(before.text, REGISTRY.get(language)).has_error, "the sample must parse"
    after = before
    for name in (names,) if isinstance(names, str) else names:
        step = PERTURBATIONS[name].apply(after, slice_)
        PERTURBATIONS[name].check(after, step, slice_)
        after = step
    assert not bare_root(after.text, REGISTRY.get(language)).has_error
    kept = path.splitlines()
    assert after.text.splitlines()[-len(kept) :] == kept  # the path is what it was
    return before, after


# --- what each one does -------------------------------------------------------------------------


@pytest.mark.parametrize("language", SAMPLES)
def test_two_independent_stores_change_places_and_the_line_map_follows(language: Language) -> None:
    sample = SAMPLES[language]
    before, after = run(REORDER, language, sample.context)
    old, new = split_lines(before.text), split_lines(after.text)
    at = sample.stores - 1
    assert (new[at], new[at + 1]) == (old[at + 1], old[at])
    assert new[:at] + new[at + 2 :] == old[:at] + old[at + 2 :]
    mapped = {
        line: entry.file_start_line + line - entry.payload_start_line
        for entry in after.line_map
        for line in range(entry.payload_start_line, entry.payload_end_line + 1)
    }
    assert mapped[sample.stores] == 10 + sample.stores
    assert mapped[sample.stores + 1] == 9 + sample.stores


@pytest.mark.parametrize("language", SAMPLES)
def test_a_store_that_nothing_reads_goes_and_its_line_stays(language: Language) -> None:
    sample = SAMPLES[language]
    before, after = run(ELIDE, language, sample.context)
    old, new = split_lines(before.text), split_lines(after.text)
    dead = range(sample.stores - 1, sample.stores + 2)
    left = "  ;" if language in {Language.JAVASCRIPT, Language.TYPESCRIPT} else ""
    assert [new[line] for line in dead] == [left] * 3
    assert all(new[i] == old[i] for i in range(len(old)) if i not in dead)
    assert after.line_map == before.line_map


@pytest.mark.parametrize("language", WITH_HELPERS)
def test_a_small_pure_helper_is_inlined_and_its_definition_goes(language: Language) -> None:
    sample = SAMPLES[language]
    assert sample.inlined is not None
    _, after = run(INLINE, language, sample.context)
    line, text = sample.inlined
    assert split_lines(after.text)[line - 1] == text
    assert "fn_2" not in after.text and "param_2" not in after.text


@pytest.mark.parametrize("language", WITH_HELPERS)
def test_a_closed_run_moves_into_a_new_helper(language: Language) -> None:
    sample = SAMPLES[language]
    assert sample.outlined is not None
    before, after = run(OUTLINE, language, sample.context)
    lines = split_lines(after.text)
    assert tuple(lines[sample.stores - 1 : sample.stores + 2]) == (*sample.outlined, "")
    assert after.line_map == before.line_map


def test_what_goes_does_not_join_the_lines_around_it() -> None:
    """``var_1`` has no semicolon: with an empty line for ``var_2`` it would be called."""
    context = (
        "function fn_3(param_4) {\n  const var_1 = param_4\n  const var_2 = 6;\n"
        "  (fn_9)(var_1);\n}\n"
    )
    _, after = run(ELIDE, Language.JAVASCRIPT, context)
    assert after.text.splitlines()[1:4] == ["  const var_1 = param_4", "  ;", "  (fn_9)(var_1);"]


# --- what each one refuses ----------------------------------------------------------------------


def swap(text: str, old: str, new: str) -> str:
    assert old in text, f"the sample has no {old!r}"
    return text.replace(old, new)


REFUSED = [
    # The second store reads the first.
    (REORDER, Language.JAVASCRIPT,
     "function fn_3() {\n  const var_1 = 5;\n  const var_2 = var_1;\n}\n"),
    (REORDER, Language.JAVA,
     "class cls_1 {\n  void fn_3() {\n    int var_1 = 5;\n    int var_2 = var_1;\n  }\n}\n"),
    # Without the semicolon the line would continue on the next one, which starts with a bracket.
    (REORDER, Language.JAVASCRIPT,
     "function fn_3() {\n  const var_1 = 5\n  const var_2 = 6;\n  (fn_9)();\n}\n"),
    # A statement shares its line, so the whole line cannot move or go.
    ((REORDER, ELIDE, OUTLINE), Language.JAVASCRIPT,
     "function fn_3() { const var_1 = 5;\n  const var_2 = 6; }\n"),
    # A name that stands in a string or in a template is not dead.
    (ELIDE, Language.JAVASCRIPT, "function fn_3() {\n  const var_1 = 5;\n  eval(`${var_1}`);\n}\n"),
    (ELIDE, Language.JAVASCRIPT, "function fn_3() {\n  const var_1 = 5;\n  eval('var_1');\n}\n"),
    # A name of the module may be read by another file; an assignment may write a field.
    ((ELIDE, OUTLINE), Language.JAVASCRIPT, "const var_1 = 5;\nconst var_2 = 6;\n"),
    ((ELIDE, OUTLINE, REORDER), Language.JAVA,
     "class cls_1 {\n  void fn_3() {\n    field_1 = 5;\n    field_2 = 6;\n  }\n}\n"),
    ((ELIDE, OUTLINE, REORDER), Language.GO,
     "package mod_1\nfunc fn_3() {\n\tvar_1 = 5\n\tvar_2 = 6\n}\n"),
    # In C# a bare name may be a property, whose getter is code; a static or volatile C variable
    # and an object of C++ do something when they are declared.
    ((ELIDE, REORDER), Language.CSHARP,
     "class cls_1 {\n  void fn_3() {\n    int var_1 = Field1;\n    int var_2 = Field2;\n  }\n}\n"),
    ((ELIDE, REORDER), Language.C,
     "void fn_3(void) {\n  static int var_1 = 5;\n  volatile int var_2 = 6;\n}\n"),
    ((ELIDE, REORDER), Language.CPP,
     "void fn_3() {\n  cls_1 var_1 = 5;\n  cls_2 var_2 = 6;\n}\n"),
    # The preprocessor decides whether the code exists.
    ((ELIDE, REORDER), Language.C,
     "void fn_3(void) {\n#ifdef const_1\n  int var_1 = 5;\n  int var_2 = 6;\n#endif\n}\n"),
    ((ELIDE, REORDER), Language.CPP,
     "#if const_1\nvoid fn_3() {\n  int var_1 = 5;\n  int var_2 = 6;\n}\n#endif\n"),
    ((ELIDE, REORDER, OUTLINE), Language.CSHARP,
     "class cls_1 {\n  void fn_3() {\n#if CONST_1\n    int var_1 = 5;\n    int var_2 = 6;\n#endif\n"
     "  }\n}\n"),
    # A helper with a side effect, a free name, two calls, a default or a second value.
    (INLINE, Language.JAVASCRIPT, swap(_JS.context, "param_3 * 2", "log(param_3)")),
    (INLINE, Language.JAVASCRIPT, swap(_JS.context, "param_3 * 2", "param_3 * var_9")),
    (INLINE, Language.JAVASCRIPT, swap(_JS.context, "return var_4", "return fn_2(var_4, 1)")),
    (INLINE, Language.JAVASCRIPT, swap(_JS.context, "param_3) {", "param_3 = 1) {")),
    (INLINE, Language.JAVASCRIPT, swap(_JS.context, "function fn_2", "async function fn_2")),
    (INLINE, Language.TYPESCRIPT, swap(_TS.context, "param_3: number", "param_3?: number")),
    # The call is a statement of its own, stands in a loop or takes a spread argument.
    (INLINE, Language.JAVASCRIPT,
     swap(_JS.context, "const var_4 = fn_2(param_4, 1);", "fn_2(1, 2);")),
    (INLINE, Language.JAVASCRIPT,
     swap(_JS.context, "const var_4 =", "for (;;) var_4 =")),
    (INLINE, Language.JAVASCRIPT, swap(_JS.context, "fn_2(param_4, 1)", "fn_2(...param_4, 1)")),
    (INLINE, Language.GO, swap(_GO.context, "var_4 := fn_2(param_4, 1)", "go fn_2(param_4, 1)")),
    # A declared type converts the value: another type in the helper, the result or the call.
    (INLINE, Language.JAVA, swap(_JAVA.context, "int param_3", "long param_3")),
    (INLINE, Language.JAVA, swap(_JAVA.context, "static int fn_2", "static long fn_2")),
    (INLINE, Language.JAVA, swap(_JAVA.context, "int param_4", "byte param_4")),
    (INLINE, Language.JAVA, swap(_JAVA.context, "param_3 * 2", "param_3 / 2")),
    (INLINE, Language.GO, swap(_GO.context, "param_4 int", "param_4 int8")),
    (INLINE, Language.CSHARP, swap(_CSHARP.context, "int param_4", "short param_4")),
    # The call sees a declaration that is not the one of its type.
    (INLINE, Language.GO,
     swap(_GO.context, "\tvar_4 :=",
          "\tif var_3 {\n\t\tparam_4 := fn_9()\n\t\tfn_9(param_4)\n\t}\n\tvar_4 :=")),
    (INLINE, Language.JAVA,
     swap(_JAVA.context, "int fn_3(int param_4) {",
          "int fn_3() {\n    { int param_4 = 1; fn_9(param_4); }")),
    # A method that another class can call or override.
    (INLINE, Language.JAVA, swap(_JAVA.context, "private static", "static")),
    (INLINE, Language.CSHARP, swap(_CSHARP.context, "private static", "public static")),
    # A run with a call that may throw, a jump, a directive or a name that is used elsewhere.
    (OUTLINE, Language.JAVA,
     "class cls_1 {\n  void fn_3() {\n    int var_1 = fn_9();\n    int var_2 = fn_8();\n  }\n}\n"),
    (OUTLINE, Language.JAVASCRIPT,
     "async function fn_3() {\n  const var_1 = await fn_9();\n  const var_2 = await fn_8();\n}\n"),
    (OUTLINE, Language.JAVASCRIPT, "function fn_3() {\n  'use strict';\n  const var_1 = 5;\n}\n"),
    (OUTLINE, Language.JAVASCRIPT,
     "function fn_3() {\n  const var_1 = 5;\n  const var_2 = 6;\n  return var_1 + var_2;\n}\n"),
    (OUTLINE, Language.GO,
     "package mod_1\nfunc fn_3() {\n\tfor {\n\t\tvar_1 := 5\n\t\tvar_2 := 6\n\t}\n}\n"),
    ((OUTLINE, INLINE), Language.C, _C.context),
]  # fmt: skip


@pytest.mark.parametrize(("names", "language", "context"), REFUSED)
def test_what_could_change_the_meaning_is_left_alone(
    names: str | tuple[str, ...], language: Language, context: str
) -> None:
    for name in (names,) if isinstance(names, str) else names:
        before, after = run(name, language, context)
        assert after == before, name


@pytest.mark.parametrize("language", SAMPLES)
def test_a_name_that_the_path_uses_keeps_its_statement(language: Language) -> None:
    sample = SAMPLES[language]
    evidence = sample.evidence.replace("(a)", "(a, var_1, var_2, var_3, fn_2)").replace(
        "+ a", "+ a + var_1 + var_2 + var_3"
    )
    for name in (ELIDE, INLINE, OUTLINE):
        before, after = run(name, language, sample.context, evidence)
        assert after == before, name


@pytest.mark.parametrize("language", SAMPLES)
@pytest.mark.parametrize("name", [ELIDE, INLINE, OUTLINE])
def test_a_changed_line_of_the_path_fails_the_check(language: Language, name: str) -> None:
    sample = SAMPLES[language]
    before, slice_ = prepared(language, sample.context, sample.evidence)
    evidence = sample.evidence.replace("param_1", "param_7")
    tampered = Perturbed(sample.context + evidence, before.line_map)
    with pytest.raises(PseudonymError):
        PERTURBATIONS[name].check(before, tampered, slice_)


# --- which language each one knows --------------------------------------------------------------


def test_a_perturbation_that_does_not_know_the_language_is_named() -> None:
    every = tuple(PERTURBATIONS)
    for language in WITH_HELPERS:
        assert not_covered(every, language) == ()
    assert not_covered(every, Language.C) == (INLINE, OUTLINE)
    assert not_covered(every, Language.RUBY) == (REORDER, ELIDE, INLINE, OUTLINE)
    assert not_covered((REORDER,), Language.RUBY) == (REORDER,)
    assert not_covered(("normalise_layout",), Language.PHP) == ()
    assert not_covered(every, Language.YAML, structured=True) == every


def test_a_language_without_a_table_is_returned_unchanged() -> None:
    before, slice_ = prepared(Language.RUBY, "def fn_2\n  var_1 = 5\n  var_2 = 6\nend\n", "fn_1\n")
    for name in (REORDER, ELIDE, INLINE, OUTLINE):
        assert PERTURBATIONS[name].apply(before, slice_) == before


# --- properties ---------------------------------------------------------------------------------

_VALUES = {
    Language.JAVASCRIPT: ("const {n} = {v};", ("5", '"aa"', "true", "null", "param_4")),
    Language.JAVA: ("int {n} = {v};", ("5", "0x1F", "param_4")),
    Language.CSHARP: ("var {n} = {v};", ("5", '"aa"', "true")),
    Language.GO: ("{n} := {v}", ("5", '"aa"', "true", "param_4")),
    Language.PYTHON: ("{n} = {v}", ("5", "'aa'", "None", "param_4")),
}
_FRAME = {
    Language.JAVASCRIPT: ("function fn_3(param_4) {\n", "}\n"),
    Language.JAVA: ("class cls_1 {\n  void fn_3(int param_4) {\n", "  }\n}\n"),
    Language.CSHARP: ("class cls_1 {\n  void fn_3(int param_4) {\n", "  }\n}\n"),
    Language.GO: ("package mod_1\nfunc fn_3(param_4 int) {\n", "}\n"),
    Language.PYTHON: ("def fn_3(param_4):\n", "    return None\n"),
}
_PYTHON_PATH = "def fn_1(param_1):\n    a = param_1\n    return db.execute(a)\n"


@st.composite
def bodies(draw: st.DrawFn) -> tuple[Language, str]:
    """A function of stores, uses of earlier names and calls, in any order."""
    language = draw(st.sampled_from(sorted(_VALUES)))
    store, values = _VALUES[language]
    ends = "" if language in {Language.GO, Language.PYTHON} else ";"
    lines, names = [], ["param_4"]
    for number in range(1, draw(st.integers(2, 9)) + 1):
        match draw(st.sampled_from(("store", "store", "store", "use", "blank"))):
            case "store":
                name = f"var_{number}"
                lines.append(store.format(n=name, v=draw(st.sampled_from(values))))
                names.append(name)
            case "use":
                lines.append(f"fn_9({draw(st.sampled_from(names))}){ends}")
            case _:
                lines.append("")
    head, tail = _FRAME[language]
    return language, head + "".join(f"    {line}\n" if line else "\n" for line in lines) + tail


def types_on(text: str, language: Language, last: int) -> list[str]:
    """The node types on the last ``last`` lines, where the candidate's path is."""
    root = bare_root(text, REGISTRY.get(language))
    first = len(split_lines(text)) - last
    out, stack = [], [root]
    while stack:
        node = stack.pop()
        if node.start_point[0] >= first:
            out.append(node.type)
        stack.extend(reversed(node.children))
    return out


@given(sample=bodies(), names=st.permutations(tuple(PERTURBATIONS)))
def test_any_order_of_perturbations_parses_and_keeps_path_and_locations(
    sample: tuple[Language, str], names: tuple[str, ...]
) -> None:
    language, context = sample
    evidence = _PYTHON_PATH if language is Language.PYTHON else SAMPLES[language].evidence
    before, slice_ = prepared(language, context, evidence)
    after = before
    for name in names:
        step = PERTURBATIONS[name].apply(after, slice_)
        PERTURBATIONS[name].check(after, step, slice_)
        after = step
    assert not bare_root(after.text, REGISTRY.get(language)).has_error
    size = evidence.count("\n")
    assert types_on(after.text, language, size) == types_on(before.text, language, size)
    # Every payload line still leads to exactly one line of a file, and none is lost.
    located = [
        (entry.segment_index, entry.file_start_line + offset)
        for entry in after.line_map
        for offset in range(entry.payload_end_line - entry.payload_start_line + 1)
    ]
    n = context.count("\n")
    assert sorted(located) == [(0, 10 + i) for i in range(n)] + [(1, 100 + i) for i in range(size)]
    assert len(split_lines(after.text)) == len(split_lines(before.text))


@pytest.mark.parametrize("language", WITH_HELPERS)
def test_inline_then_outline_keeps_every_location(language: Language) -> None:
    before, after = run((INLINE, OUTLINE), language, SAMPLES[language].context)
    assert after.text != before.text and after.line_map == before.line_map
    assert len(split_lines(after.text)) == len(split_lines(before.text))
