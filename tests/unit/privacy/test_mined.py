"""``privacy.mined``: the business words of a repository, and which of them a scan hides."""

from functools import cache
from pathlib import Path
from typing import Literal

import pytest

from codekavach.config import Settings
from codekavach.core.models import Language, Location
from codekavach.ingest.langdetect import detect_language
from codekavach.parsing import REGISTRY, parse
from codekavach.parsing.imports import DefaultImportResolver, ImportRef, attach_imports
from codekavach.parsing.symbols import SymbolTable, build_symbol_table
from codekavach.privacy.detect.mining import MinedTerm
from codekavach.privacy.mined import (
    applicable,
    mine_repository,
    own_names,
    vocabulary_literals,
)
from tests.support.kavachbank import FIXTURE_ROOT

SOURCES = {".py", ".js", ".ts"}


@cache
def mined_from_the_sample() -> tuple[MinedTerm, ...]:
    """The miner over KavachBank with no term configured."""
    settings = Settings()
    tables: dict[str, SymbolTable] = {}
    literals = []
    languages = set()
    for path in sorted(FIXTURE_ROOT.rglob("*")):
        name = path.relative_to(FIXTURE_ROOT).as_posix()
        if path.suffix not in SOURCES or "node_modules" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        language = detect_language(name, text.encode())
        parsed = parse(name, language, text)
        languages.add(language)
        tables[name] = build_symbol_table(parsed, REGISTRY.get(language))
        literals += vocabulary_literals(name, parsed, settings)
    return mine_repository(
        tables,
        literals,
        languages=languages,
        settings=settings,
        own_names=own_names(settings, FIXTURE_ROOT),
        limit=500,
    )


# The words of ground-truth/terms.txt that general code does not use (a "status" or a "limit" is
# no business word).
BUSINESS = (
    *("kavachbank", "bonus", "bounce", "cheque", "deposit", "overdraft", "penalty", "senior"),
    *("band", "festival", "loyalty", "uplift", "salary", "balance", "beneficiary", "neft"),
    *("eligibility", "velocity", "premium", "maintenance", "citizen", "risk", "score", "account"),
)


def test_the_business_words_of_the_sample_are_among_the_fifty_best() -> None:
    best = [term.term for term in mined_from_the_sample()[:50]]
    assert [word for word in BUSINESS if word not in best] == []


def test_every_word_a_scan_can_hide_is_applied() -> None:
    applied = applicable(mined_from_the_sample())
    assert {"settlement", "payment", "bonus", "cheque"} <= applied
    assert {"account", "accounts", "risk"} <= applied  # although our own instructions use them


def test_no_credential_alphabet_or_public_name_is_proposed() -> None:
    words = {form for term in mined_from_the_sample() for form in term.forms}
    assert not {w for w in words if w in "abcdefghijklmnopqrstuvwxyz" or w.startswith("akia")}
    assert not words & {"flask", "jsonify", "crypto", "minimum", "execute", "hunter"}


def literals_of(source: str) -> list[str]:
    parsed = parse("a.py", Language.PYTHON, source)
    return [item.raw_text for item in vocabulary_literals("a.py", parsed, Settings())]


def test_a_string_on_the_line_of_a_secret_is_not_vocabulary() -> None:
    source = 'password = "Overdraft2Zq9xLm"\n'  # pragma: allowlist secret
    assert literals_of(source + 'label = "overdraftRate"\n') == ["overdraftRate"]


@pytest.mark.parametrize(("origin", "proposed"), [("stdlib", False), ("third_party", True)])
def test_a_library_that_is_not_known_to_be_public_may_be_the_clients_own(
    origin: Literal["stdlib", "third_party"], proposed: bool
) -> None:
    names = "".join(f"kosha_{letter} = 1\n" for letter in "xyz")
    parsed = parse("a.py", Language.PYTHON, "import kosha.core as core\n" + names)
    table = build_symbol_table(parsed, REGISTRY.get(Language.PYTHON))
    where = Location(path="a.py", start_line=1, end_line=1)
    ref = ImportRef(module="kosha.core", origin=origin, location=where, bound="core")
    table = table.model_copy(update={"imports": (ref,)})
    mined = mine_repository(
        {"a.py": table}, (), languages={Language.PYTHON}, settings=Settings(), own_names=()
    )
    assert ("kosha" in {term.term for term in mined}) is proposed


def _mined_from(language: Language, path: str, source: str) -> set[str]:
    parsed = parse(path, language, source)
    table = build_symbol_table(parsed, REGISTRY.get(language))
    table = attach_imports(
        table, parsed, DefaultImportResolver(language), project_root=Path("/nowhere")
    )
    mined = mine_repository({path: table}, (), languages={language}, settings=Settings())
    return {word for term in mined for word in term.forms}


def test_the_path_of_a_listed_package_is_not_the_clients_vocabulary() -> None:
    package = "org.springframework.security.config.annotation.web.configurers"
    source = f"import {package}.AbstractHttpConfigurer;\nclass KoshaVault {{ KoshaVault kosha; }}\n"
    words = _mined_from(Language.JAVA, "A.java", source)
    assert "kosha" in words
    assert words.isdisjoint({"configurer", "configurers"})


def test_the_name_a_client_gives_to_a_public_package_is_vocabulary() -> None:
    source = (
        "import hashlib as kosha\nkosha.md5(kosha_a)\nkosha_b = kosha.new(kosha_a)\nkosha_c = 1\n"
    )
    assert "kosha" in _mined_from(Language.PYTHON, "a.py", source)


def test_a_listed_term_is_not_mined_again() -> None:
    settings = Settings.model_validate({"privacy": {"domain_terms": ["overdraft ladder"]}})
    parsed = parse("a.py", Language.PYTHON, "overdraft_a = 1\noverdraft_b = 2\noverdraft_c = 3\n")
    table = build_symbol_table(parsed, REGISTRY.get(Language.PYTHON))
    options = {"languages": {Language.PYTHON}, "own_names": ()}
    assert mine_repository({"a.py": table}, (), settings=Settings(), **options)  # type: ignore[arg-type]
    assert mine_repository({"a.py": table}, (), settings=settings, **options) == ()  # type: ignore[arg-type]


def test_the_project_is_called_by_its_setting_or_its_directory(tmp_path: Path) -> None:
    named = Settings.model_validate({"project": {"name": "Kosha Pay"}})
    assert own_names(named, tmp_path) == ("Kosha Pay",)
    assert own_names(Settings(), tmp_path) == (tmp_path.name,)
