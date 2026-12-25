"""The business words of one repository, and which of them a scan hides (E08-04, ADR-0026).

Owning epic: E08.

``mine_repository`` runs the miner over the parsed files with every exclusion in place. Both users
call it, so they see the same words: ``codekavach privacy terms suggest`` lists them for review, and
the prepare stage redacts them when ``privacy.domain_miner.apply`` says so.

**Never proposed.** A word already in ``privacy.domain_terms``; a keyword or builtin; any word of a
name that stays in clear by design, which are the names of the public allowlist and the paths that
are imported from the standard library or from a package of the allowlist (a package that is in
neither may be the client's own, and so may the local name of an import); and the words of
a string that is a credential, because a key is not vocabulary and the secret detectors own it.

A word that CodeKavach's own instructions use as well (``account``, ``risk``) is hidden like any
other: the redactor and the guard tell the client's text from what the tool wrote around it.

The words are client data. They live in memory, in the detector of the scan; the attestation and
the scan's figures hold their number.
"""

from collections.abc import Collection, Iterable, Mapping
from pathlib import Path
from typing import Final

from codekavach.config import Settings
from codekavach.core.models import Language, RawCode
from codekavach.ingest.langdetect import detect_language
from codekavach.parsing import REGISTRY
from codekavach.parsing.imports import ImportRef
from codekavach.parsing.models import LiteralSpan, ParsedFile
from codekavach.parsing.symbols import SymbolTable
from codekavach.privacy.detect.build import masking_registry
from codekavach.privacy.detect.mining import (
    DEFAULT_LIMIT,
    MinedTerm,
    bundled_baseline,
    eligible_words,
    mine_domain_terms,
)
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.pseudonymise.allowlist import NoAllowlistError, PublicAllowlist
from codekavach.privacy.pseudonymise.classify import top_package

MIN_KEY_LENGTH: Final = 8


def _words(names: Iterable[str]) -> frozenset[str]:
    return frozenset(word for name in names for word in eligible_words(name))


def _public_words(
    tables: Mapping[str, SymbolTable], languages: Collection[Language], settings: Settings
) -> frozenset[str]:
    names: set[str] = set()
    listed: dict[Language, PublicAllowlist] = {}
    for language in sorted(languages, key=lambda item: item.value):
        spec = REGISTRY.get(language)
        names.update(spec.keywords, spec.builtins)
        try:
            allowlist = PublicAllowlist.from_settings(language, settings)
        except NoAllowlistError:
            continue
        names |= allowlist.names()
        listed[language] = allowlist
    for path, table in tables.items():
        language = detect_language(path, b"")
        for ref in table.imports:
            if _is_public_import(ref, language, listed.get(language)):
                names.update(name for name in (ref.module, ref.imported) if name)
    return _words(names)


def _is_public_import(ref: ImportRef, language: Language, listed: PublicAllowlist | None) -> bool:
    """Whether the pseudonymiser leaves the path of this import in clear.

    A guess about the origin is none, and the local name of an import is the client's to choose.
    """
    if ref.origin == "stdlib":
        return True
    if ref.origin != "third_party" or ref.conservative or listed is None:
        return False
    return listed.is_public_module(top_package(ref.module, language))


def own_names(settings: Settings, root: Path) -> tuple[str, ...]:
    """What the project is called: its configured name, or its directory as reports do."""
    return (settings.project.name or root.resolve().name,)


def _looks_like_a_key(text: str) -> bool:
    """One long run with digits or both cases: worth asking the secret detectors about."""
    mixed = any(char.isdigit() for char in text) or not (text.islower() or text.isupper())
    return len(text) >= MIN_KEY_LENGTH and mixed and not any(char.isspace() for char in text)


def vocabulary_literals(path: str, parsed: ParsedFile, settings: Settings) -> list[LiteralSpan]:
    """The string literals of one file, without the ones on whose lines a secret was found."""
    registry = masking_registry()
    lines = parsed.source.expose().split("\n")
    secret: dict[int, bool] = {}
    kept: list[LiteralSpan] = []
    for literal in parsed.string_literals():
        if _looks_like_a_key(literal.raw_text):
            number = literal.location.start_line
            if number not in secret:
                line = lines[number - 1] if number <= len(lines) else literal.raw_text
                secret[number] = bool(
                    detect_all(
                        RawCode(line),
                        path=path,
                        language=parsed.language,
                        settings=settings,
                        registry=registry,
                    )
                )
            if secret[number]:
                continue
        kept.append(literal)
    return kept


def mine_repository(
    tables: Mapping[str, SymbolTable],
    literals: Iterable[LiteralSpan],
    *,
    languages: Collection[Language],
    settings: Settings,
    own_names: Collection[str] = (),
    limit: int = DEFAULT_LIMIT,
) -> tuple[MinedTerm, ...]:
    """The business words of a repository, best first, under ``privacy.domain_miner``."""
    miner = settings.privacy.domain_miner
    known = _words(settings.privacy.domain_terms) | _public_words(tables, languages, settings)
    mined = mine_domain_terms(
        tables.values(),
        literals,
        baseline=bundled_baseline(),
        excluded=known.__contains__,
        own_names=own_names,
        limit=min(limit, miner.max_terms),
    )
    return keep_normalised(mined, miner.min_score)


def keep_normalised(mined: tuple[MinedTerm, ...], min_score: float) -> tuple[MinedTerm, ...]:
    """The terms whose score, divided by the best score, is at least ``min_score`` (E26-02).

    ``privacy.domain_miner.min_score`` is on a 0 to 1 scale, so it means the same in a small and
    a large repository; the raw score depends on how much code there is.
    """
    best = max((term.score for term in mined), default=0.0)
    if best <= 0:
        return mined
    return tuple(term for term in mined if term.score / best >= min_score)


def applicable(mined: Iterable[MinedTerm]) -> frozenset[str]:
    """Every form of the mined terms, which is what a scan hides."""
    return frozenset(word for term in mined for word in term.forms)
