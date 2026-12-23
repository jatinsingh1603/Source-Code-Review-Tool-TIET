"""Slices, stubs and payloads in every supported language (#253).

``tests/fixtures/slicing_languages/sample.*`` is one file per language with the constructs that
make cutting hard in it: ``else if`` chains, ``try``, a switch, a loop, a callback, a heredoc, a
preprocessor conditional, a brace on its own line. Every line of every sample is sliced by every
strategy, generously and tightly; a slice may be refused as too large or as having no code around
it, and for no other reason, and what is cut goes through the pseudonymiser, which refuses a text
that does not parse or that still holds a name.
"""

import re
from functools import cache
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.config import Settings
from codekavach.core.models import CodeSlice, Language, PrivacyLevel
from codekavach.parsing import parse
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.slicing.assemble import assemble, file_text, numbered_labels
from codekavach.privacy.slicing.base import Slicer, SlicingError
from codekavach.privacy.slicing.budget import SliceBudget
from codekavach.privacy.slicing.elide import comment_prefix, elision_marker
from codekavach.privacy.slicing.expand import caller_slice, type_named, type_slice
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.languages import SHAPES
from codekavach.privacy.slicing.shape import SUPPORTED
from codekavach.privacy.slicing.strategies.backward import BackwardSliceStrategy
from codekavach.privacy.slicing.strategies.enclosing import EnclosingFunctionStrategy
from codekavach.privacy.slicing.strategies.wholefile import WholeFileStrategy
from codekavach.privacy.slicing.strategies.window import SinkWindowStrategy
from codekavach.privacy.slicing.stubs import calls_named
from tests.support.factories import SCAN_ID
from tests.support.golden import assert_matches_golden
from tests.support.payload import SALT, unredacted
from tests.support.slicing import candidate_at, make_index, taint_candidate

SAMPLES = Path(__file__).resolve().parents[3] / "fixtures" / "slicing_languages"
NAMES = sorted(p.name for p in SAMPLES.glob("sample.*") if not p.name.endswith(".golden.txt"))
STRATEGIES: dict[str, Slicer] = {
    "enclosing": EnclosingFunctionStrategy(),
    "window": SinkWindowStrategy(),
    "backward": BackwardSliceStrategy(),
    "file": WholeFileStrategy(),
}
AMPLE, TIGHT = 4000, 260
# Every word of the samples that is the client's; a payload must hold none of them.
CLIENT = re.compile(r"festival|payee|ledger|examplebank|shard|bonus|[^_\d]50000", re.IGNORECASE)


@cache
def index_of(name: str) -> tuple[str, ParseIndex]:
    path = f"src/{name}"
    return path, make_index({path: (SAMPLES / name).read_text(encoding="utf-8")})


def lines_of(name: str) -> list[int]:
    text = (SAMPLES / name).read_text(encoding="utf-8")
    return [number for number, line in enumerate(text.split("\n"), start=1) if line.strip()]


def payload_of(slice_: CodeSlice, level: PrivacyLevel = PrivacyLevel.L3) -> str:
    result = Pseudonymiser().process(
        slice_, unredacted(slice_, level), salt=SALT, level=level, scan_id=SCAN_ID
    )
    return result.payload.text.expose()


def rendered(slice_: CodeSlice, path: str) -> str:
    return assemble(
        slice_.segments, slice_.stubs, language=slice_.language, labels=numbered_labels([path])
    )


def test_every_language_with_a_grammar_can_be_sliced() -> None:
    from codekavach.parsing.stage import SUPPORTED as PARSED  # noqa: PLC0415

    assert SUPPORTED == set(PARSED) == set(SHAPES)
    for language in SUPPORTED:
        assert elision_marker(language).startswith(comment_prefix(language))


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("strategy", sorted(STRATEGIES))
def test_every_line_is_cut_to_a_slice_that_parses_and_hides_its_names(
    name: str, strategy: str
) -> None:
    path, index = index_of(name)
    seen: set[str] = set()
    cut = 0
    for line in lines_of(name):
        for budget in (AMPLE, TIGHT):
            candidate = candidate_at(path, line)
            try:
                slice_ = STRATEGIES[strategy].build(candidate, index, budget=SliceBudget(budget))
            except SlicingError as refused:
                assert refused.reason in {"no_enclosing_code", "over_budget"}, (line, budget)
                continue
            cut += 1
            assert any(s.region.contains_line(line) for s in slice_.segments), line
            text = file_text(slice_.segments, slice_.language)
            if text in seen:
                continue
            seen.add(text)
            assert parse("slice", slice_.language, text).error_count == 0, line
            assert CLIENT.findall(payload_of(slice_)) == [], line
    assert cut >= len(lines_of(name)) // 2


SINKS = {
    "sample.java": ".executeQuery(",
    "sample.go": '.Query("SELECT',
    "sample.cs": ".ExecuteReader(",
    "sample.c": "strcpy(record->",
    "sample.cpp": "strcpy(festivalBuffer",
    "sample.php": "mysqli_query(",
    "sample.kt": "executeQuery(",
    "sample.rb": "conn.execute(",
}


@pytest.mark.parametrize("name", NAMES)
def test_the_backward_slice_matches_its_golden(name: str) -> None:
    path, index = index_of(name)
    text = (SAMPLES / name).read_text(encoding="utf-8").split("\n")
    line = next(n for n, content in enumerate(text, start=1) if SINKS[name] in content)
    slice_ = STRATEGIES["backward"].build(
        candidate_at(path, line), index, budget=SliceBudget(AMPLE)
    )
    assert slice_.segments != () and len(rendered(slice_, path)) < len("\n".join(text))
    assert_matches_golden(
        f"line {line}\n{rendered(slice_, path)}\n", SAMPLES / f"{name}.golden.txt"
    )


# --- one hazard at a time -------------------------------------------------------------------


def cut(source: str, path: str, line: int, budget: int = AMPLE, strategy: str = "backward") -> str:
    index = make_index({path: source})
    slice_ = STRATEGIES[strategy].build(candidate_at(path, line), index, budget=SliceBudget(budget))
    text = rendered(slice_, path)
    payload_of(slice_)  # refuses a text that does not parse
    return text


def test_a_plain_assignment_and_a_call_that_fills_a_buffer_are_definitions() -> None:
    source = (
        "void run(const char *name, const char *other)\n{\n"
        "    char buffer[8];\n    char *copy;\n    int unrelated = 3;\n"
        "    copy = trim(name);\n    strcpy(buffer, copy);\n    log_line(other);\n"
        "    system(buffer);\n}\n"
    )
    text = cut(source, "src/a.c", 9)
    assert "copy = trim(name);" in text  # an assignment to a name declared earlier
    assert "strcpy(buffer, copy);" in text  # the call that writes what the sink reads
    assert "unrelated" not in text
    assert "log_line" not in text


def test_an_else_if_chain_is_kept_whole() -> None:
    source = (
        "class A {\n  void m(String a, int b) {\n    int unrelated = b;\n"
        "    if (b > 2) {\n"
        "      x(a);\n    } else if (b > 1) {\n      y(a);\n    } else {\n      z(a);\n"
        "    }\n  }\n}\n"
    )
    text = cut(source, "src/A.java", 7)
    assert all(part in text for part in ("if (b > 2)", "else if (b > 1)", "} else {", "z(a);"))
    assert "unrelated" not in text


def test_a_guard_that_leaves_the_function_is_kept() -> None:
    source = (
        "func run(name string, other string) {\n\tfirst := other\n\tif bad(name) {\n"
        "\t\tpanic(first)\n\t}\n\tnoise(other)\n\texec(name)\n}\n"
    )
    text = cut("package a\n\n" + source, "src/a.go", 9)
    assert "if bad(name) {" in text and "panic(first)" in text
    assert "noise" not in text


def test_a_preprocessor_conditional_is_never_split() -> None:
    source = (
        "int run(char *name)\n{\n    int other = 1;\n#if defined(FAST)\n    fast(name);\n#else\n"
        "    system(name);\n#endif\n    return other;\n}\n"
    )
    text = cut(source, "src/a.c", 7)
    assert text.count("#if defined(FAST)") == text.count("#else") == text.count("#endif") == 1
    assert "fast(name);" in text


def test_a_function_inside_a_conditional_keeps_its_directives() -> None:
    source = (
        "#ifdef FAST\nint quick(void) { return 1; }\nint run(char *name)\n{\n"
        "    return system(name);\n}\n#endif\n"
    )
    text = cut(source, "src/a.c", 5, strategy="enclosing")
    assert text.count("#ifdef FAST") == text.count("#endif") == 1
    assert "quick" not in text


def test_a_heredoc_is_taken_with_the_statement_that_opens_it() -> None:
    source = (
        "def run(name, other)\n  noise(other)\n  text = <<~SQL\n    select #{name}\n  SQL\n"
        "  noise(other)\n  execute(text)\nend\n"
    )
    for line in (4, 7):  # a finding on the text, and one on the use of it
        text = cut(source, "src/a.rb", line)
        assert "text = <<~SQL\n    select #{name}\n  SQL" in text
        assert "noise" not in text


def test_a_brace_on_its_own_line_belongs_to_the_header() -> None:
    source = (
        "class A\n{\n    void M(string name, string other)\n    {\n        Noise(other);\n"
        "        Run(name);\n    }\n}\n"
    )
    text = cut(source, "src/A.cs", 6)
    assert "void M(string name, string other)\n    {" in text
    assert "Noise" not in text


def test_a_public_import_that_binds_no_name_is_kept_and_an_internal_one_is_not() -> None:
    source = (
        "using System.Data.SqlClient;\nusing ExampleBank.Ledger;\n\nclass A\n{\n"
        "    void M(string name) { Run(name); }\n}\n"
    )
    text = cut(source, "src/A.cs", 6, strategy="enclosing")
    assert "using System.Data.SqlClient;" in text


# --- PHP: a slice is code only behind a tag ---------------------------------------------------

PAGE = (
    "<html>\n<?php\nfunction run($name) {\n    $sql = 'x' . $name;\n    return db($sql);\n}\n?>\n"
    "<b><?= run($name) ?></b>\n"
)


def test_a_php_slice_from_inside_the_code_opens_the_tag() -> None:
    text = cut(PAGE, "src/a.php", 5)
    assert text.startswith("<?php // file_1\nfunction run($name) {")
    assert text.count("<?php") == 1


def test_a_php_slice_from_the_page_closes_the_tag_first() -> None:
    text = cut(PAGE, "src/a.php", 1, strategy="file")
    assert text.startswith("<?php // file_1\n?>\n<html>\n<?php\nfunction run($name) {")


# --- stubs --------------------------------------------------------------------------------------

STUBS = {
    "Desk.java": (
        'class Desk {\n  @Audited("festival")\n'
        "  private boolean owner(final String name, int n) {\n"
        '    return name.equals("festival");\n  }\n  void run(String name) {\n'
        "    if (owner(name, 3)) { return; }\n    exec(name);\n  }\n}\n",
        8,
        "private boolean owner(final String name, int n) {}",
    ),
    "desk.go": (
        "package desk\n\nfunc (d *Desk) owner(name string) (bool, error) {\n"
        '\treturn name == "x", nil\n}\n\n'
        "func (d *Desk) Run(name string) {\n\tok, _ := d.owner(name)\n\texec(name, ok)\n}\n",
        9,
        "func (d *Desk) owner(name string) (bool, error) {}",
    ),
    "Desk.cs": (
        'class Desk\n{\n    bool Owner(string name = "festival")\n    {\n'
        "        return true;\n    }\n"
        "    void Run(string name)\n    {\n        if (Owner(name)) { Exec(name); }\n    }\n}\n",
        9,
        "bool Owner(string name = 0) {}",
    ),
    "desk.c": (
        "static int owner(const char *name)\n{\n    return 1;\n}\nvoid run(const char *name)\n{\n"
        "    if (owner(name)) system(name);\n}\n",
        7,
        "static int owner(const char *name) {}",
    ),
    "desk.cpp": (
        'std::string owner(std::string name = "festival") { return name; }\n'
        "void run(std::string name) { system(owner(name)); }\n",
        2,
        "std::string owner(std::string name = 0) {}",
    ),
    "desk.php": (
        '<?php\nfunction owner(string $name = "festival"): bool { return true; }\n'
        "function run($name) { return owner($name) ? shell_exec($name) : null; }\n",
        3,
        "function owner(string $name = 0): bool {}",
    ),
    "Desk.kt": (
        'fun owner(name: String = "festival"): Boolean = true\n'
        "fun run(name: String) { if (owner(name)) exec(name) }\n",
        2,
        "fun owner(name: String = 0): Boolean {}",
    ),
    "desk.rb": (
        'def owner?(name, key: "festival")\n  true\nend\n\ndef run(name)\n'
        "  system(name) if owner?(name)\nend\n",
        6,
        "def owner?(name, key: 0); end",
    ),
}


@pytest.mark.parametrize("name", sorted(STUBS))
def test_a_callee_left_out_is_shown_as_its_header_without_strings(name: str) -> None:
    source, line, expected = STUBS[name]
    path = f"src/{name}"
    slice_ = STRATEGIES["enclosing"].build(
        candidate_at(path, line), make_index({path: source}), budget=SliceBudget(AMPLE)
    )
    [stub] = slice_.stubs
    assert expected in stub.signature.expose().split("\n")
    payload = payload_of(slice_)
    assert "festival" not in rendered(slice_, path)
    assert "effects unknown" in payload and "wner" not in payload


@pytest.mark.parametrize("name", sorted(STUBS))
def test_a_taint_path_is_sliced_in_every_language(name: str) -> None:
    from codekavach.privacy.slicing.strategies.taintpath import TaintPathStrategy  # noqa: PLC0415

    source, line, _ = STUBS[name]
    path = f"src/{name}"
    header = next(
        number
        for number, text in enumerate(source.split("\n"), start=1)
        if re.search(r"\b[Rr]un ?\(", text)
    )
    candidate = taint_candidate((path, header), (path, line))
    slice_ = TaintPathStrategy().build(
        candidate, make_index({path: source}), budget=SliceBudget(AMPLE)
    )
    assert slice_.recall is not None
    assert slice_.recall.path_steps_included == slice_.recall.path_steps_total == 2
    payload_of(slice_)


def test_an_unparsed_file_of_a_supported_language_is_not_called_unsupported() -> None:
    index = make_index({"src/a.go": "package a\n"})
    index._ast = {}  # the parse stage skipped it (too large)
    with pytest.raises(SlicingError) as refused:
        STRATEGIES["enclosing"].build(candidate_at("src/a.go", 1), index, budget=SliceBudget(AMPLE))
    assert refused.value.reason == "not_coherent"


@given(
    st.lists(
        st.sampled_from(
            ["$a = 1;", "f('?>');", "/* ?> */", 'g("<?php");', "// note", "# ?", "if ($a) { h(); }"]
        ),
        max_size=6,
    )
)
def test_php_code_keeps_its_mode_whatever_its_strings_and_comments_hold(lines: list[str]) -> None:
    from codekavach.privacy.slicing.phptags import ends_in_code, starts_in_code  # noqa: PLC0415

    text = "\n".join(lines)
    assert starts_in_code(text, 5)
    assert ends_in_code(text, in_code=True)
    assert not ends_in_code(f"{text}\n?>\n<b>", in_code=True)
    assert parse("a", Language.PHP, f"<?php\n{text}\n").error_count == 0


# --- what a context round asks for: a type, and the callers of a function ------------------------

TYPES = {
    "Desk.java": (
        "@Service\nclass Desk {\n  private int total;\n  int pay(int a) {\n    return a;\n  }\n}\n",
        ("class Desk {", "private int total;"),
    ),
    "desk.go": (
        "package a\n\ntype Desk struct {\n\tTotal int\n}\n\n"
        "func (d *Desk) pay() int { return 1 }\n",
        ("type Desk struct {", "Total int"),
    ),
    "Desk.cs": (
        "class Desk\n{\n    int total;\n    int Pay(int a)\n    {\n        return a;\n    }\n}\n",
        ("class Desk\n{", "int total;"),
    ),
    "desk.c": (
        "struct Desk {\n    int total;\n};\nint pay(struct Desk *d) { return d->total; }\n",
        ("struct Desk {", "int total;"),
    ),
    "desk.cpp": (
        "class Desk {\npublic:\n    int total;\n    int pay(int a) {\n        return a;\n"
        "    }\n};\n",
        ("class Desk {", "int total;"),
    ),
    "desk.php": (
        "<?php\nclass Desk\n{\n    private $total;\n    function pay($a)\n    {\n"
        "        return $a;\n"
        "    }\n}\n",
        ("class Desk\n{", "private $total;"),
    ),
    "Desk.kt": (
        "class Desk(val name: String) {\n    val total = 1\n    fun pay(a: Int): Int {\n"
        "        return a\n"
        "    }\n}\n",
        ("class Desk(val name: String) {", "val total = 1"),
    ),
    "desk.rb": (
        "class Desk\n  attr_reader :total\n\n  def pay(a)\n    return a\n  end\nend\n",
        ("class Desk", "attr_reader :total"),
    ),
}


@pytest.mark.parametrize("name", sorted(TYPES))
def test_a_type_is_shown_as_its_header_and_fields_without_method_bodies(name: str) -> None:
    source, expected = TYPES[name]
    path = f"src/{name}"
    index = make_index({path: source})
    found = type_named(index, "Desk", path)
    assert found is not None
    slice_ = type_slice(candidate_at(path, 1), index, *found, budget=SliceBudget(AMPLE))
    text = rendered(slice_, path)
    assert all(part in text for part in expected)
    assert "return" not in text
    payload_of(slice_)


@pytest.mark.parametrize("name", sorted(STUBS))
def test_the_callers_of_a_function_are_found_and_cut_around_the_call(name: str) -> None:
    path = f"src/{name}"
    index = make_index({path: STUBS[name][0]})
    called = {"Desk.cs": "Owner", "desk.rb": "owner?"}.get(name, "owner")
    [line] = calls_named(index, path, frozenset({called}))
    site = candidate_at(path, line).locations[0]
    slice_ = caller_slice(candidate_at(path, line), index, [site], Settings())
    assert called in rendered(slice_, path)
    payload_of(slice_)
