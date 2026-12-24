"""A business word where a placeholder is not code: the slice is sent without the word (#253).

A word in a string or a comment becomes a placeholder. A loop label, the tag of a heredoc, the
path of an ``#include <...>``, a macro body, the tag of a Go field and a public name cannot hold
one, so the renamer replaces the word there. Every one of these slices used to be refused.
"""

import re

import pytest

from codekavach.config.models.root import Settings
from codekavach.core.models import Language, PrivacyLevel
from codekavach.core.pipeline.items import PRIVACY_PSEUDONYMISE_FAILED
from codekavach.parsing import parse
from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.detect.terms import DomainTermDetector, fold
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.residue import keywords_of
from codekavach.privacy.redact.numbering import PlaceholderNumbering
from codekavach.privacy.sanitise import SanitiseError, Sanitiser
from tests.support.factories import SCAN_ID, make_candidate
from tests.support.payload import SALT, segment, slice_of

pytestmark = pytest.mark.privacy

# name: (language, the listed terms, the code)
PLACES = {
    "c-include": (
        Language.C,
        ("marigold",),
        '#include <marigold/store.h>\n#include "marigold/x.h"\nint a;',
    ),
    "c-short-include-segment": (Language.C, ("marigold",), "#include <ubs/marigold.h>\nint a;"),
    "c-public-include": (Language.C, ("openssl",), "#include <openssl/evp.h>\nint a;"),
    "c-macro": (
        Language.C,
        ("marigold", "saffron"),
        '#define COPY(marigold_to, b) puts("saffron", marigold_to, saffron_fn(b))\nint a;',
    ),
    "c-pragma": (Language.C, ("marigold",), '#pragma message("by marigold")\nint a;'),
    "c-goto": (
        Language.C,
        ("saffron",),
        "int f() {\n  goto saffron_fail;\nsaffron_fail:\n  return 1;\n}",
    ),
    "cpp-include": (Language.CPP, ("marigold",), "#include <marigold/store.hpp>\nint a;"),
    "cpp-raw-string": (
        Language.CPP,
        ("saffron",),
        'const char *a = R"SAFFRON(the saffron text)SAFFRON";',
    ),
    "csharp-region": (
        Language.CSHARP,
        ("saffron",),
        "#region saffron desk\nclass A { }\n#endregion",
    ),
    "go-tag": (
        Language.GO,
        ("zephyr",),
        'package a\n\ntype A struct {\n\tZephyrName string `json:"zephyrName" db:"zephyr_name"`\n}',
    ),
    "go-tag-of-another-form": (
        Language.GO,
        ("zephyr",),
        "package a\n\ntype A struct {\n\tOther string `zephyr text`\n}",
    ),
    "java-label": (
        Language.JAVA,
        ("saffron",),
        "class A {\n  void f() {\n    saffron: for (;;) { break saffron; }\n  }\n}",
    ),
    "javascript-label": (
        Language.JAVASCRIPT,
        ("saffron",),
        "function f() {\n  saffron: for (;;) { break saffron; }\n}",
    ),
    "kotlin-label": (
        Language.KOTLIN,
        ("saffron",),
        "fun a() {\n  saffronLoop@ for (i in b) {\n    if (i) continue@saffronLoop\n  }\n}",
    ),
    "php-heredoc": (Language.PHP, ("saffron",), "$a = <<<SAFFRON\nthe saffron $b\nSAFFRON;"),
    "php-nowdoc": (Language.PHP, ("saffron",), "$a = <<<'SAFFRON'\nthe saffron\nSAFFRON;"),
    "ruby-heredoc": (Language.RUBY, ("saffron",), "a = <<~SAFFRON\n  the saffron #{b}\nSAFFRON\n"),
    "ruby-public-tag": (Language.RUBY, ("yaml",), "a = <<~YAML\n  text\nYAML\n"),
    "ruby-data": (Language.RUBY, ("saffron",), "a = 1\n__END__\nsaffron 12"),
    "python-public-member": (
        Language.PYTHON,
        ("fetchall",),
        'import sqlite3\n\n\ndef f(c):\n    return c.execute("SELECT 1").fetchall()',
    ),
    "python-package": (
        Language.PYTHON,
        ("sqlite3",),
        'import sqlite3\n\n\ndef f(c):\n    return sqlite3.connect("sqlite3")',
    ),
    "java-public-type": (
        Language.JAVA,
        ("statement",),
        "import java.sql.Statement;\nclass A {\n  void f(Statement s) { s.close(); }\n}",
    ),
    "typescript-number": (Language.TYPESCRIPT, ("73125",), "const a = 73125;\nconst b = 73_125;"),
}
WORDS = {word for _, terms, _ in PLACES.values() for word in terms}


def sent(language: Language, terms: tuple[str, ...], source: str, level: PrivacyLevel) -> str:
    registry = DetectorRegistry()
    registry.register(DomainTermDetector(terms))
    settings = Settings()
    sanitiser = Sanitiser(
        settings=settings,
        registry=registry,
        numbering=PlaceholderNumbering(SALT),
        engine=Pseudonymiser(),
        salt=SALT,
        scan_id=str(SCAN_ID),
    )
    slice_ = slice_of(segment("a", 5, source.rstrip("\n").split("\n")), language=language)
    payload, _ = sanitiser.run(
        make_candidate(language=language), slice_, level, generator=PseudonymGenerator(SALT)
    )
    return payload.text.expose()


@pytest.mark.parametrize("level", [PrivacyLevel.L2, PrivacyLevel.L3])
@pytest.mark.parametrize("place", sorted(PLACES))
def test_the_slice_is_sent_as_code_without_the_word(place: str, level: PrivacyLevel) -> None:
    language, terms, source = PLACES[place]
    text = sent(language, terms, source, level)
    assert not [term for term in terms if fold(term) in fold(text)]
    assert parse("payload", language, text).error_count == 0


def test_the_two_ends_of_a_label_still_agree() -> None:
    language, terms, source = PLACES["kotlin-label"]
    text = sent(language, terms, source, PrivacyLevel.L3)
    label = text.split("@ for")[0].split()[-1]
    assert f"continue@{label}\n" in text


def test_a_go_tag_still_names_its_field() -> None:
    language, terms, source = PLACES["go-tag"]
    text = sent(language, terms, source, PrivacyLevel.L3)
    field = text.split(" string `")[0].split()[-1]
    assert f'`json:"{field}" db:"{field}"`' in text


def test_a_macro_body_still_names_the_functions_of_the_file() -> None:
    source = "#define A(x) saffron_fn(x)\nint saffron_fn(int b) { return b; }"
    text = sent(Language.C, ("saffron",), source, PrivacyLevel.L3)
    name = text.split("int ")[1].split("(")[0]
    body = next(line for line in text.split("\n") if line.startswith("#define")).split(") ", 1)[1]
    assert body.startswith(f"{name}(")


# A listed term that is a part of a keyword, and code of the client that holds it as well.
IN_KEYWORDS = {
    Language.PYTHON: ("port", "import os\n\n\ndef f(port, a):\n    return os.stat('port')"),
    Language.JAVASCRIPT: ("port", 'import fs from "fs";\nconst portName = "a port";'),
    Language.TYPESCRIPT: ("face", 'interface A { faceValue: string }\nconst a = "face";'),
    Language.JAVA: ("face", 'interface A { }\nclass B { String faceValue = "face"; }'),
    Language.KOTLIN: ("port", 'import java.io.File\nval portName = "port"'),
    Language.C: ("turn", "int turnover(int a) { return a; } // turn"),
    Language.CPP: (
        "name",
        "#define A 1\nnamespace a { template <typename T> T name(T b) { return b; } }",
    ),
    Language.CSHARP: ("name", 'namespace A { class B { string userName = "name"; } }'),
    Language.GO: ("port", 'package a\n\nimport "os"\n\nvar portName = "port"'),
    Language.PHP: ("name", "<?php\nnamespace A;\n$userName = 'name';"),
    Language.RUBY: ("turn", "def f(turnover)\n  return 'turn'\nend"),
}


@pytest.mark.parametrize("language", sorted(IN_KEYWORDS))
def test_a_keyword_that_only_contains_the_word_stays_and_the_word_goes(language: Language) -> None:
    term, source = IN_KEYWORDS[language]
    text = sent(language, (term,), source, PrivacyLevel.L3)
    holders = {word for word in keywords_of(language) if term in word}
    left = {word for word in re.findall(r"\w+", text) if term in word.lower()}
    assert left
    assert left <= holders
    assert parse("payload", language, text).error_count == 0


@pytest.mark.parametrize(
    ("language", "term", "source"),
    [
        (Language.PYTHON, "return", "def f(a):\n    return a"),
        (Language.JAVA, "class", "class A { }"),
        (Language.GO, "package", "package a"),
    ],
)
def test_a_word_of_the_grammar_cannot_be_hidden_so_nothing_is_sent(
    language: Language, term: str, source: str
) -> None:
    with pytest.raises(SanitiseError) as failure:
        sent(language, (term,), source, PrivacyLevel.L3)
    assert failure.value.code == PRIVACY_PSEUDONYMISE_FAILED
