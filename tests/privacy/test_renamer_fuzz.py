"""The renamers keep producing parseable, structurally identical code with no original names left.

Issue E28-02, renamer fuzzing. Every input, generated or mutated, must pass four properties:

- ``parse``: the renamed text re-parses with no more error nodes than the input had;
- ``isomorphism``: its named node types, in pre-order and without comments, equal the input's
  (each shorthand property the renamer expanded counted as the pair it became);
- ``survival``: no internal identifier of four characters or more is left in it, except the names
  the classifier kept public;
- ``stability``: under a fixed salt the same input gives the same text, and a second pass keeps
  the shape and adds no original name back.

Idempotence in the strict sense is not one of them: an original name spelled like a token
(``fn_1``) is renamed like any other (I6), so a second pass renames the first pass's tokens
(see ``tests/unit/privacy/pseudonymise/test_rename_properties.py``). ``stability`` is the part of
idempotence that holds.

Generated input comes from small templates per language filled with hypothesis names. Mutated
input takes the Python and JavaScript canary corpus files and adds one hazard each: non-ASCII
identifiers, a very long name, a shadowed builtin, keywords used as field names and nested
quoting. A failure writes the source and the diff to a temporary directory and names only that
directory and the failed properties, never the source, since a corpus file may be third-party
code. The negative tests break a correct renaming in three ways and check that the property that
should catch each one does.
"""

import difflib
import itertools
import re
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codekavach.core.models import Language, RawCode
from codekavach.parsing import parse
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist
from codekavach.privacy.pseudonymise.classify import IdentifierClass
from codekavach.privacy.pseudonymise.plan import EditReason, RenamePlan
from codekavach.privacy.pseudonymise.renamers.registry import default_registry
from tests.support.canary import materialise
from tests.support.rename import Renamed, expanded_starts, node_types, rename_text
from tests.unit.privacy.pseudonymise.test_rename_properties import (
    GO_ALLOWLIST,
    GO_TEMPLATE,
    JAVA_ALLOWLIST,
    JAVA_TEMPLATE,
    JAVASCRIPT_ALLOWLIST,
    PYTHON_ALLOWLIST,
    internal_names,
    javascript_program,
    python_program,
)

pytestmark = pytest.mark.privacy

WORD = re.compile(r"[\w$]+")
SURVIVAL_LENGTH = 4
PATHS = {
    Language.PYTHON: "case.py",
    Language.JAVASCRIPT: "case.js",
    Language.JAVA: "A.java",
    Language.GO: "a.go",
}


@dataclass(frozen=True)
class Outcome:
    """The properties a renamed text failed; empty when it passed all four."""

    failed: tuple[str, ...]


def internal_names_of(renamed: Renamed) -> set[str]:
    """Internal identifiers of four characters or more, less every name kept public."""
    decisions = renamed.classification.decisions
    internal = {
        d.name
        for d in decisions
        if d.classification is IdentifierClass.INTERNAL and len(d.name) >= SURVIVAL_LENGTH
    }
    return internal - set(renamed.classification.kept_public_names())


def check(language: Language, renamed: Renamed, text: str, *, path: str) -> Outcome:
    """Which of ``parse``, ``isomorphism`` and ``survival`` ``text`` fails as a renaming."""
    failed: list[str] = []
    again = parse(path, language, text)
    if again.error_count > renamed.parsed.error_count:
        failed.append("parse")
    expanded = expanded_starts(renamed)
    if node_types(again.tree) != node_types(renamed.parsed.tree, expanded=expanded):
        failed.append("isomorphism")
    if internal_names_of(renamed) & set(WORD.findall(text)):
        failed.append("survival")
    return Outcome(tuple(failed))


def stability(language: Language, source: str, renamed: Renamed, *, path: str) -> bool:
    """The same text again under the fixed salt; a second pass keeps the shape and leaks nothing."""
    if rename_text(language, source, extra=(), path=path).text != renamed.text:
        return False
    twice = rename_text(language, renamed.text, extra=(), path=path)
    shape = node_types(parse(path, language, twice.text).tree) == node_types(
        parse(path, language, renamed.text).tree
    )
    return shape and not internal_names_of(renamed) & set(WORD.findall(twice.text))


def report(source: str, text: str, failed: tuple[str, ...]) -> str:
    """Write the failing source and the diff to a new directory; the message names only that."""
    where = Path(tempfile.mkdtemp(prefix="codekavach-renamer-fuzz-"))
    (where / "source.txt").write_text(source, encoding="utf-8")
    diff = difflib.unified_diff(
        source.splitlines(keepends=True), text.splitlines(keepends=True), "source", "renamed"
    )
    (where / "diff.txt").write_text("".join(diff), encoding="utf-8")
    return f"renamer properties failed: {list(failed)}; source and diff in {where}"


def assert_renames_well(language: Language, source: str, *, path: str | None = None) -> None:
    where = path or PATHS[language]
    renamed = rename_text(language, source, extra=(), path=where)
    failed = check(language, renamed, renamed.text, path=where).failed
    if not stability(language, source, renamed, path=where):
        failed = (*failed, "stability")
    assert not failed, report(source, renamed.text, failed)


# Generated input ---------------------------------------------------------------------------


def _python_unit(count: int) -> st.SearchStrategy[str]:
    names = internal_names(PYTHON_ALLOWLIST, 7 * count)
    return names.map(
        lambda found: "\n".join(python_program(found[7 * i : 7 * i + 7]) for i in range(count))
    )


def _javascript_unit(count: int) -> st.SearchStrategy[str]:
    names = internal_names(JAVASCRIPT_ALLOWLIST, 9 * count)
    return names.map(
        lambda found: "\n".join(javascript_program(found[9 * i : 9 * i + 9]) for i in range(count))
    )


def _java(names: list[str]) -> str:
    pk, klass, a, f, p, q, i, l = names  # noqa: E741 - the template's own letters
    return JAVA_TEMPLATE.format(pk=pk, C=klass.capitalize(), a=a, f=f, p=p, q=q, i=i, l=l)


def _go(names: list[str]) -> str:
    pk, klass, a, f, p, q, i, k, l = names  # noqa: E741
    return GO_TEMPLATE.format(pk=pk, C=klass, a=a, f=f, p=p, q=q, i=i, k=k, l=l)


@settings(max_examples=20, deadline=None)
@given(source=st.integers(1, 3).flatmap(_python_unit))
def test_generated_python_keeps_the_four_properties(source: str) -> None:
    assert_renames_well(Language.PYTHON, source)


@settings(max_examples=20, deadline=None)
@given(source=st.integers(1, 3).flatmap(_javascript_unit))
def test_generated_javascript_keeps_the_four_properties(source: str) -> None:
    assert_renames_well(Language.JAVASCRIPT, source)


@settings(max_examples=20, deadline=None)
@given(names=internal_names(JAVA_ALLOWLIST, 8))
def test_generated_java_keeps_the_four_properties(names: list[str]) -> None:
    assert_renames_well(Language.JAVA, _java(names))


@settings(max_examples=20, deadline=None)
@given(names=internal_names(GO_ALLOWLIST, 9))
def test_generated_go_keeps_the_four_properties(names: list[str]) -> None:
    assert_renames_well(Language.GO, _go(names))


# The E09-07 languages: one template each, filled with names that no allowlist keeps.
MORE_TEMPLATES: dict[Language, tuple[str, str]] = {
    Language.KOTLIN: (
        "a.kt",
        "package {p}\n\n"
        "class {C}(val {a}: Long) {{\n"
        "    fun {f}({x}: Long): Long = {a} + {x}\n"
        "}}\n\n"
        "fun {g}({y}: List<{C}>): Long = {y}.map {{ it.{f}(1) }}.sumOf {{ {z} -> {z} }}\n",
    ),
    Language.PHP: (
        "a.php",
        "<?php\n"
        "class {C}\n{{\n"
        "    private int ${a} = 0;\n"
        "    public function {f}(int ${x}): int {{ return $this->{a} + ${x}; }}\n"
        "}}\n\n"
        "function {g}(array ${y}): array {{ return array_map(fn(${z}) => ${z} * 2, ${y}); }}\n",
    ),
    Language.CSHARP: (
        "A.cs",
        "namespace {P}\n{{\n"
        "    public class {C}\n    {{\n"
        "        private long {a};\n"
        "        public long {F}(long {x}) => {a} + {x};\n"
        "        public static int {G}(int[] {y})\n"
        "        {{ var {z} = 0; foreach (var {w} in {y}) {{ {z} += {w}; }} return {z}; }}\n"
        "    }}\n}}\n",
    ),
    Language.RUBY: (
        "a.rb",
        "class {C}\n"
        "  attr_accessor :{a}\n\n"
        "  def {f}({x})\n    @{a} = {x}\n    [{x}].map {{ |{z}| {z} * 2 }}\n  end\nend\n\n"
        "def {g}({y})\n  {y}.{f}(1)\nend\n",
    ),
    Language.C: (
        "a.c",
        "struct {a} {{ int {x}; }};\n\n"
        "static int {f}(const struct {a} *{y}, int {z})\n{{\n"
        "    int {w} = {y}->{x};\n    for (int {v} = 0; {v} < {z}; {v}++) {{ {w} += {v}; }}\n"
        "    return {w};\n}}\n",
    ),
    Language.CPP: (
        "a.cpp",
        "namespace {p} {{\n"
        "class {C} {{\n public:\n  explicit {C}(int {x}) : {a}({x}) {{}}\n"
        "  int {f}() const {{ return {a}; }}\n private:\n  int {a};\n}};\n"
        "int {g}(int {y}) {{ auto {z} = [{y}](int {w}) {{ return {y} + {w}; }}; return {z}(1); }}\n"
        "}}  // namespace {p}\n",
    ),
}
MORE_LANGUAGES = sorted(MORE_TEMPLATES, key=lambda language: language.value)


def _more_source(language: Language, names: list[str]) -> str:
    p, c, a, f, g, x, y, z, w, v = names
    template = MORE_TEMPLATES[language][1]
    return template.format(
        p=p, P=p.capitalize(), C=c.capitalize(), a=a, f=f, F=f.capitalize(), g=g,
        G=g.capitalize(), x=x, y=y, z=z, w=w, v=v,
    )  # fmt: skip


@pytest.mark.parametrize("language", MORE_LANGUAGES, ids=lambda language: language.value)
@settings(max_examples=15, deadline=None)
@given(data=st.data())
def test_generated_e09_07_languages_keep_the_four_properties(
    language: Language, data: st.DataObject
) -> None:
    allowlist = PublicAllowlist.bundled(language)
    names = data.draw(internal_names(allowlist, 10))
    path, _ = MORE_TEMPLATES[language]
    assert_renames_well(language, _more_source(language, names), path=path)


# Mutated corpus input ------------------------------------------------------------------------

CORPUS = {
    Language.PYTHON: "python/payout_engine.py",
    Language.JAVASCRIPT: "javascript/settlement.js",
}
LONG = "ledger" + "x" * 250
HAZARDS: dict[Language, dict[str, str]] = {
    Language.PYTHON: {
        "unicode_identifier": "\n\ndef gebühr_rechnen(betrag_über):\n    return betrag_über\n",
        "long_name": f"\n\ndef {LONG}(amount):\n    return amount\n",
        "shadowed_builtin": "\n\ndef shadow_sorted(sorted, input):\n    return sorted(input)\n",
        "keyword_field": (
            "\n\ndef keyword_field(holder):\n    return holder.class_, holder.async_\n"
        ),
        "nested_quoting": (
            "\n\ndef nested_quote(label):\n"
            "    return f\"outer {label + 'inner'} {f'{label!r}'}\" + 'it\\'s \"deep\"'\n"
        ),
    },
    Language.JAVASCRIPT: {
        "unicode_identifier": "\nfunction gebührRechnen(betragÜber) {\n  return betragÜber;\n}\n",
        "long_name": f"\nfunction {LONG}(amount) {{\n  return amount;\n}}\n",
        "shadowed_builtin": (
            "\nfunction shadowJson(JSON, value) {\n  return JSON.parse(value);\n}\n"
        ),
        "keyword_field": (
            "\nfunction keywordField(holder) {\n"
            "  holder.class = 1;\n  holder.return = holder.default;\n  return holder;\n}\n"
        ),
        "nested_quoting": (
            "\nfunction nestedQuote(label) {\n"
            "  return `outer ${label + 'inner \"deep\"' + `${label}`}`;\n}\n"
        ),
    },
}
CASES = [(language, hazard) for language, table in HAZARDS.items() for hazard in table]
CASE_IDS = [f"{lang}-{hazard}" for lang, hazard in CASES]


@pytest.fixture(scope="module")
def corpus() -> Path:
    return materialise(Path(tempfile.mkdtemp(prefix="codekavach-canary-")))


@pytest.mark.parametrize(("language", "hazard"), CASES, ids=CASE_IDS)
def test_mutated_corpus_files_keep_the_four_properties(
    language: Language, hazard: str, corpus: Path
) -> None:
    name = CORPUS[language]
    source = (corpus / name).read_text(encoding="utf-8") + HAZARDS[language][hazard]
    assert parse(name, language, source).error_count == 0, f"hazard {hazard} does not parse"
    assert_renames_well(language, source, path=name)


def test_every_hazard_class_is_planted_in_every_mutated_language() -> None:
    expected = {"unicode_identifier", "long_name", "shadowed_builtin", "keyword_field"}
    for table in HAZARDS.values():
        assert expected | {"nested_quoting"} == set(table)


# A renamer that is wrong is caught ---------------------------------------------------------


def _skip_one_occurrence(language: Language, source: str, renamed: Renamed) -> str:
    """Apply the plan less one identifier edit of an internal name of four or more characters."""
    data = source.encode("utf-8")
    internal = internal_names_of(renamed)
    edits = renamed.plan.edits
    drop = next(
        i
        for i, edit in enumerate(edits)
        if edit.reason is EditReason.IDENTIFIER
        and data[edit.start_byte : edit.end_byte].decode("utf-8") in internal
    )
    plan = RenamePlan(edits=edits[:drop] + edits[drop + 1 :])
    return default_registry().get(language).rename(RawCode(source), plan)


def _reorder_statements(language: Language, source: str, renamed: Renamed) -> str:
    """Swap the first two top-level statements of different types in the renamed text."""
    del source
    tree = parse(PATHS[language], language, renamed.text).tree
    assert tree is not None
    children = [c for c in tree.root_node.named_children if c.type != "comment"]
    first, second = next((a, b) for a, b in itertools.pairwise(children) if a.type != b.type)
    data = renamed.text.encode("utf-8")
    swapped = (
        data[: first.start_byte]
        + data[second.start_byte : second.end_byte]
        + data[first.end_byte : second.start_byte]
        + data[first.start_byte : first.end_byte]
        + data[second.end_byte :]
    )
    return swapped.decode("utf-8")


def _unparseable(language: Language, source: str, renamed: Renamed) -> str:
    """Drop the last closing parenthesis of the renamed text."""
    del language, source
    cut = renamed.text.rindex(")")
    return renamed.text[:cut] + renamed.text[cut + 1 :]


BROKEN: dict[str, tuple[Callable[[Language, str, Renamed], str], str]] = {
    "skips_one_occurrence": (_skip_one_occurrence, "survival"),
    "reorders_statements": (_reorder_statements, "isomorphism"),
    "produces_unparseable_output": (_unparseable, "parse"),
}
NEGATIVE_SOURCE = {
    Language.PYTHON: (
        "import json\n\n"
        "LIMIT_TOTAL = 3\n\n"
        "def settle_batch(ledger, amount):\n"
        "    running = ledger + amount\n"
        "    return json.dumps(running)\n"
    ),
    Language.JAVASCRIPT: (
        "const limitTotal = 3;\n\n"
        "function settleBatch(ledger, amount) {\n"
        "  const running = ledger + amount + limitTotal;\n"
        "  return JSON.stringify(running);\n"
        "}\n"
    ),
}


@pytest.mark.parametrize("language", list(NEGATIVE_SOURCE))
@pytest.mark.parametrize("broken", list(BROKEN))
def test_a_broken_renamer_is_caught_by_the_property_named(language: Language, broken: str) -> None:
    source = NEGATIVE_SOURCE[language]
    renamed = rename_text(language, source, extra=(), path=PATHS[language])
    assert check(language, renamed, renamed.text, path=PATHS[language]).failed == ()
    damage, expected = BROKEN[broken]
    outcome = check(language, renamed, damage(language, source, renamed), path=PATHS[language])
    assert expected in outcome.failed


def test_the_failure_report_names_a_directory_not_the_source() -> None:
    source = "secret_marker_value = 1\n"
    message = report(source, "var_1 = 1\n", ("survival",))
    assert "secret_marker_value" not in message
    where = Path(message.rsplit(" in ", 1)[1])
    assert (where / "source.txt").read_text(encoding="utf-8") == source
    assert "secret_marker_value" in (where / "diff.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize("language", list(NEGATIVE_SOURCE))
def test_a_file_that_starts_with_whitespace_renames_like_one_that_does_not(
    language: Language,
) -> None:
    """Offsets count from the file's first byte, not the root node's (a bug the suite found).

    The second pass is where it showed: the first pass blanks a leading comment, so the tree's
    root starts after whitespace and every member-access lookup was read off by that much.
    """
    source = NEGATIVE_SOURCE[language]
    plain = rename_text(language, source, extra=(), path=PATHS[language]).text
    padded = rename_text(language, "\n\n   \n" + source, extra=(), path=PATHS[language]).text
    assert padded == "\n\n   \n" + plain
    assert_renames_well(language, "   \n\n" + source)
