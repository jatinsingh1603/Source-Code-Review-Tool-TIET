"""Text that is no identifier, string, number or comment does not leave in clear (I6, #253).

Each template puts a client word in a place of one grammar that neither the symbol table nor the
parse queries cover, and the property holds for any word: the payload does not contain it.
"""

import re
from pathlib import Path
from typing import cast

import pytest
from hypothesis import given
from hypothesis import strategies as st
from tree_sitter import Node

from codekavach.core.models import Language, PrivacyLevel
from codekavach.parsing import REGISTRY, parse
from codekavach.parsing.imports import DefaultImportResolver, attach_imports
from codekavach.parsing.symbols import build_symbol_table
from codekavach.privacy.pseudonymise import residue
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist
from codekavach.privacy.pseudonymise.classify import classify_all
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.plan import RenameEdit
from codekavach.privacy.pseudonymise.renamers.registry import default_registry
from tests.support.factories import SCAN_ID
from tests.support.payload import SALT, segment, slice_of, unredacted

SUFFIXES = {
    ".py": Language.PYTHON,
    ".js": Language.JAVASCRIPT,
    ".ts": Language.TYPESCRIPT,
    ".java": Language.JAVA,
    ".go": Language.GO,
    ".kt": Language.KOTLIN,
    ".php": Language.PHP,
    ".cs": Language.CSHARP,
    ".rb": Language.RUBY,
    ".c": Language.C,
    ".cpp": Language.CPP,
}
# ``{w}`` is the client's word.
PLACES = {
    "csharp-region": (Language.CSHARP, "#region {w} desk\nclass A {{ }}\n#endregion"),
    "csharp-error": (Language.CSHARP, "#warning {w} is old\nclass A {{ }}"),
    "c-include": (Language.C, "#include <{w}/{w}.h>\nint a;"),
    "c-pragma": (Language.C, '#pragma message("{w}")\nint a;'),
    "c-macro": (Language.C, "#define A {w}_x + 1\nint a;"),
    "cpp-raw-string": (Language.CPP, 'const char *a = R"{w}(text)...{w}";'.replace("...", "")),
    "php-page": (Language.PHP, "<p>{w} desk</p>\n<?php $a = 1; ?>\n<b>{w}</b>"),
    "php-heredoc": (Language.PHP, "$a = <<<{w}\ntext\n{w};"),
    "php-nowdoc": (Language.PHP, "$a = <<<'{w}'\ntext\n{w};"),
    "kotlin-label": (
        Language.KOTLIN,
        "fun a() {{\n  {w}@ for (i in b) {{\n    if (i) continue@{w}\n  }}\n}}",
    ),
    "ruby-heredoc": (Language.RUBY, "a = <<~{w}\n  text\n{w}\n"),
    "ruby-data": (Language.RUBY, "a = 1\n__END__\n{w} text"),
}
WORDS = st.from_regex(r"\Aq[a-z]{4,9}\Z").map(str)


def payload(language: Language, source: str) -> str:
    # A page starts its file; code is cut from further down.
    first = 1 if source.startswith("<") else 5
    slice_ = slice_of(segment("a", first, source.rstrip("\n").split("\n")), language=language)
    result = Pseudonymiser().process(
        slice_, unredacted(slice_), salt=SALT, level=PrivacyLevel.L3, scan_id=SCAN_ID
    )
    return result.payload.text.expose()


@pytest.mark.parametrize("place", sorted(PLACES))
@given(word=WORDS)
def test_a_client_word_does_not_survive_in_any_place_of_the_grammar(place: str, word: str) -> None:
    language, template = PLACES[place]
    source = template.format(w=word)
    assert word in source
    text = payload(language, source)
    assert word not in text
    assert parse("a", language, text).error_count == 0


def test_the_two_ends_of_a_tag_and_a_label_and_its_jump_still_agree() -> None:
    kotlin = payload(
        Language.KOTLIN,
        "fun a() {\n  outerDesk@ for (i in b) {\n    innerDesk@ for (j in i) {\n"
        "      if (j) continue@outerDesk\n      break@innerDesk\n    }\n  }\n}",
    )
    labels = re.findall(r"(var_\d+)@ for", kotlin)
    assert len(set(labels)) == 2
    assert f"continue@{labels[0]}" in kotlin and f"break@{labels[1]}" in kotlin
    php = payload(Language.PHP, "$a = <<<LEDGER\ntext\nLEDGER;")
    opened = re.search(r"<<<(\w+)", php)
    assert opened is not None and f"\n{opened.group(1)};" in php


def test_public_words_in_the_same_places_stay() -> None:
    c = payload(
        Language.C, "#include <stdio.h>\n#include <openssl/evp.h>\n#include <sys/wait.h>\nint a;"
    )
    assert "<stdio.h>" in c and "<openssl/evp.h>" in c and "<sys/wait.h>" in c
    assert "<<~SQL" in payload(Language.RUBY, "a = <<~SQL\n  text\nSQL\n")
    page = payload(Language.PHP, '<a href="?q=<?= $q ?>">Ledger</a>\n<?php $a = 1; ?>')
    assert '<a href="?' in page and "Ledger" not in page
    ruby = payload(
        Language.RUBY, "require 'openssl'\nrequire 'ledger/core'\nrequire_relative 'json'"
    )
    assert "require 'openssl'" in ruby and "ledger" not in ruby and "'json'" not in ruby


@pytest.mark.parametrize("digits", ["500012", "7719034455"])
def test_a_number_in_free_text_or_in_a_macro_is_not_kept(digits: str) -> None:
    assert digits not in payload(Language.PHP, f"<p>desk {digits}</p>\n<?php $a = 1; ?>")
    assert digits not in payload(Language.C, f"#define TRANSFER_LIMIT ({digits}UL)\nint a;")


def test_a_security_number_in_a_macro_is_judged_by_the_macros_name() -> None:
    text = payload(Language.C, "#define SERVER_PORT 8443\n#define LEDGER_TOTAL 8443\nint a;")
    assert text.count("8443") == 1


FIXTURES = Path(__file__).parents[3] / "fixtures" / "pseudonymise" / "rename"


@pytest.mark.parametrize(
    "path",
    [path for path in sorted(FIXTURES.rglob("*")) if path.suffix in SUFFIXES],
    ids=lambda path: path.name,
)
def test_skipping_the_decided_parts_of_a_tree_changes_no_edit(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def edits() -> tuple[RenameEdit, ...]:
        language = SUFFIXES[path.suffix]
        parsed = parse(path.name, language, path.read_text(encoding="utf-8"))
        table = attach_imports(
            build_symbol_table(parsed, REGISTRY.get(language)),
            parsed,
            DefaultImportResolver(language),
            project_root=Path(),
        )
        allowlist = PublicAllowlist.bundled(language)
        return (
            default_registry()
            .get(language)
            .plan(
                parsed,
                classify_all(parsed, table, allowlist=allowlist),
                PseudonymGenerator(SALT),
                allowlist=allowlist,
            )
            .edits
        )

    pruned = edits()
    monkeypatch.setattr(residue, "_open_words", lambda data, *_: b"\x01" * len(data))
    assert edits() == pruned


def test_a_file_whose_words_are_all_decided_costs_no_walk_of_its_tree() -> None:
    source = b"if (left == right) { return left; }" * 400
    names = [match.span() for match in re.finditer(rb"left|right", source)]
    visited: list[int] = []

    class Root:
        type = "program"
        start_byte = 0
        end_byte = len(source)

        @property
        def children(self) -> list[object]:
            visited.append(1)
            return []

    edits = residue.residue_edits(
        cast(Node, Root()),
        source,
        names,
        special=[],
        is_public={"if", "return"}.__contains__,
        token_for=str,
    )
    assert edits == [] and visited == []
