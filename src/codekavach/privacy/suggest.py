"""``suggest_terms``: the backend of ``codekavach privacy terms suggest`` (E08-04).

Owning epic: E08.

Mines the domain vocabulary of one stored scan (``privacy.mined``) and writes the candidates to a
**suggestion file in the state directory**, in the format of a terms file, one term per line with a
comment above it that holds the score and where the word was seen. The file is a proposal for a
person to review: :func:`accept_terms` adds the words the person kept to the file that
``privacy.domain_terms_file`` names, and from then on they are listed terms, in every scan and
whatever ``privacy.domain_miner`` says. The suggestion file lives in the state directory, which is
private to the user, and not in the project, because a list mined from the repository is a summary
of the client's vocabulary and must not be created somewhere that may be committed.

The returned :class:`Suggestion` carries a short ``sample`` for the operator's terminal. The
command prints it in human mode only; it is never put into a JSON envelope or a log.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from codekavach.config import Settings
from codekavach.config.constants import MAX_CONFIG_BYTES
from codekavach.config.domain_terms import parse_terms
from codekavach.config.toml_source import read_bounded_text
from codekavach.core.models import Language
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout, atomic_write_bytes
from codekavach.ingest.encoding import read_source_text
from codekavach.ingest.models import SourceFile
from codekavach.parsing import parse
from codekavach.parsing.models import LiteralSpan
from codekavach.parsing.symbols import SymbolsArtefact
from codekavach.privacy.detect.mining import DEFAULT_LIMIT, MinedTerm
from codekavach.privacy.detect.terms import fold
from codekavach.privacy.mined import mine_repository, own_names, vocabulary_literals

SUGGESTION_DIR: Final = "suggestions"
SAMPLE_SIZE: Final = 10
MAX_LITERAL_FILES: Final = 5_000
HEADER: Final = (
    "# Domain-term suggestions mined from scan {scan}.\n"
    "# Delete the words you do not want hidden, then run\n"
    "#   codekavach privacy terms suggest --accept THIS_FILE\n"
    "# to add the others to privacy.domain_terms_file. This file describes your code's\n"
    "# vocabulary: do not commit it.\n"
)


@dataclass(frozen=True)
class Suggestion:
    """What was written and a short sample for the terminal."""

    scan_id: str
    path: Path
    count: int
    files_examined: int
    sample: tuple[MinedTerm, ...]
    terms: tuple[str, ...]
    """Every suggested term, best first. Client words: for :func:`accept_terms` only."""


@dataclass(frozen=True)
class Accepted:
    """What :func:`accept_terms` did to the terms file."""

    path: Path
    added: int
    listed: int


def accept_terms(terms_file: Path, words: Iterable[str]) -> Accepted:
    """Append the ``words`` that ``terms_file`` does not list yet; its other lines stay as they are.

    A word is listed already when it matches the same text as a line of the file, whatever its case
    and separators. Nothing is written when there is nothing to add.

    Raises:
        ConfigError: the file cannot be read, or the result would be no valid terms file.
    """
    before, _ = read_bounded_text(terms_file, max_bytes=MAX_CONFIG_BYTES, confine_to=None)
    known = {fold(term) for term in parse_terms(before, source=str(terms_file))}
    added: list[str] = []
    for word in words:
        if fold(word) not in known:
            known.add(fold(word))
            added.append(word)
    text = before
    if added:
        separator = "" if not before or before.endswith("\n") else "\n"
        text = before + separator + "\n".join(added) + "\n"
    listed = len(parse_terms(text, source=str(terms_file)))
    if added:
        atomic_write_bytes(terms_file, text.encode("utf-8"))
    return Accepted(terms_file, len(added), listed)


def _literals(
    files: list[SourceFile], tables: set[str], root: Path, settings: Settings
) -> list[LiteralSpan]:
    found: list[LiteralSpan] = []
    for file in sorted(files, key=lambda item: item.path)[:MAX_LITERAL_FILES]:
        if str(file.path) not in tables:
            continue
        target = root / str(file.path)
        try:
            if target.is_symlink() or target.stat().st_size > settings.parsing.max_source_bytes:
                continue
            parsed = parse(str(file.path), file.language, read_source_text(target))
            found.extend(vocabulary_literals(str(file.path), parsed, settings))
        except (OSError, LookupError, ValueError):
            continue
    return found


def render(scan_id: str, terms: tuple[MinedTerm, ...]) -> str:
    """The suggestion file text."""
    lines = [HEADER.format(scan=scan_id)]
    for item in terms:
        kinds = ", ".join(item.sample_kinds)
        words = "\n".join(item.forms)
        lines.append(f"# score {item.score:.2f}, seen {item.occurrences}, in {kinds}\n{words}\n")
    return "\n".join(lines)


def suggest_terms(
    layout: StateLayout,
    scan_id: str,
    *,
    settings: Settings,
    project_root: Path,
    limit: int = DEFAULT_LIMIT,
) -> Suggestion:
    """Mine the vocabulary of ``scan_id`` and write the suggestion file under ``layout``.

    Raises:
        LookupError: the scan has no ``symbols`` artefact (the parse stage did not run).
    """
    store = OnDiskArtefactStore.open_existing(layout, scan_id)
    symbols = store.get(keys.SYMBOLS, SymbolsArtefact)
    files = store.get_list(keys.FILES, SourceFile)
    languages = {file.language for file in files if str(file.path) in symbols.tables}
    languages.discard(Language.UNKNOWN)
    mined = mine_repository(
        symbols.tables,
        _literals(files, set(symbols.tables), project_root, settings),
        languages=languages,
        settings=settings,
        own_names=own_names(settings, project_root),
        limit=limit,
    )
    target = layout.contain(layout.root / SUGGESTION_DIR / f"domain-terms-{scan_id}.txt")
    atomic_write_bytes(target, render(scan_id, mined).encode("utf-8"))
    return Suggestion(
        scan_id=scan_id,
        path=target,
        count=len(mined),
        files_examined=len(symbols.tables),
        sample=mined[:SAMPLE_SIZE],
        terms=tuple(form for term in mined for form in term.forms),
    )
