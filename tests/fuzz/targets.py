"""Fuzzing targets over untrusted input (E40-01).

Each target takes arbitrary bytes and returns ``None``. It raises only when it finds a defect: an
exception other than the error the code under test declares for bad input, output that breaks the
property the target states, or a file written outside its own temporary directory. The targets
are ordered as the issue asks: SARIF ingestion, the renamers and the restore engine first, then
placeholder parsing, ledger records, the terms file, archive entry names and configuration
loading.
"""

import tempfile
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from codekavach.analysis.engines.sarif.errors import SarifFormatError, SarifSizeError
from codekavach.analysis.engines.sarif.ingest import ingest_sarif, validate_log
from codekavach.config import Settings
from codekavach.config.domain_terms import MAX_TERM_LENGTH, MIN_TERM_LENGTH, parse_terms
from codekavach.config.errors import ConfigError
from codekavach.config.toml_source import parse_toml_bytes
from codekavach.core.models import Language
from codekavach.core.models.egress import EgressRecord
from codekavach.core.models.payload import find_placeholders, parse_placeholder
from codekavach.ingest.limits import IngestLimits
from codekavach.ingest.sources.archive import entry_parts, link_escapes
from codekavach.ingest.sources.base import UnsafeArchiveEntry
from codekavach.parsing import parse
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.generator import PseudonymKind
from codekavach.privacy.pseudonymise.mapping import MappingBatch, MappingEntry
from codekavach.privacy.restore.engine import RestoreEngine, check_restored_text
from codekavach.privacy.restore.errors import RestoreError
from codekavach.privacy.vault.keys import KeySource, SecretBytes
from codekavach.privacy.vault.store import Vault
from tests.support.factories import make_payload, make_slice, make_verdict
from tests.support.rename import rename_text

Target = Callable[[bytes], None]
ENGINE_ROOT: Final = Path(tempfile.mkdtemp(prefix="codekavach-fuzz-root-"))
(ENGINE_ROOT / "app.py").write_text("print('x')\n" * 5, encoding="utf-8")


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


# --- SARIF ingestion ------------------------------------------------------------------------


def fuzz_sarif(data: bytes) -> None:
    """A SARIF log is checked or refused with the declared errors; candidates stay in the root."""
    problems = validate_log(data)
    assert isinstance(problems, list)
    before = sorted(path.name for path in ENGINE_ROOT.iterdir())
    try:
        candidates = ingest_sarif(data, engine_id="fuzz", root=ENGINE_ROOT, engine_version=None)
    except (SarifFormatError, SarifSizeError):
        return
    assert sorted(path.name for path in ENGINE_ROOT.iterdir()) == before
    for candidate in candidates:
        for location in candidate.locations:
            assert not Path(location.path).is_absolute()
            assert ".." not in Path(location.path).parts


# --- the renamers ---------------------------------------------------------------------------


def _renamer(language: Language, path: str) -> Target:
    def fuzz(data: bytes) -> None:
        """The renamed text re-parses no worse than the input, or the declared error is raised."""
        source = _text(data)
        before = parse(path, language, source)
        if before.timed_out:
            return
        try:
            renamed = rename_text(language, source, extra=(), path=path)
        except PseudonymError:
            return
        after = parse(path, language, renamed.text)
        assert after.timed_out or after.error_count <= before.error_count

    fuzz.__name__ = f"fuzz_renamer_{language.value}"
    return fuzz


fuzz_renamer_python = _renamer(Language.PYTHON, "fuzz.py")
fuzz_renamer_javascript = _renamer(Language.JAVASCRIPT, "fuzz.js")


# --- the restore engine ---------------------------------------------------------------------

KNOWN: Final = {"fn_1": "settleledger", "var_2": "payoutrow"}
FOREIGN: Final = {"fn_1": "otherclientfn", "var_3": "otherclientvar"}
KEY: Final = SecretBytes(b"\x5a" * 32)


@cache
def _vault() -> Vault:
    path = Path(tempfile.mkdtemp(prefix="codekavach-fuzz-vault-")) / "vault.db"
    vault = Vault(path, KeySource.EPHEMERAL, KEY)
    vault.__enter__()
    for scan, mapping in (("scan_fuzz_own", KNOWN), ("scan_fuzz_other", FOREIGN)):
        entries = tuple(
            MappingEntry(token, original, PseudonymKind(token.split("_")[0]), "fuzz")
            for token, original in mapping.items()
        )
        vault.put(MappingBatch(scan, entries))
    return vault


def fuzz_restore(data: bytes) -> None:
    """Model text never brings back an original that is not in this payload's mapping."""
    text = _text(data)
    try:
        verdict = make_verdict(reasoning=text, impact=text, remediation="", cited_lines=())
    except ValidationError:
        return
    engine = RestoreEngine(_vault(), scan_id="scan_fuzz_own")
    try:
        restored = engine.restore(verdict, make_payload(), make_slice())
    except RestoreError:
        return
    for field in (restored.reasoning, restored.impact):
        for original in FOREIGN.values():
            assert original not in field or original in text
    if not restored.verdict_dropped:
        check_restored_text(restored.reasoning)


# --- placeholder parsing --------------------------------------------------------------------


def fuzz_placeholder(data: bytes) -> None:
    """Every placeholder found parses, and parsing anything else raises the declared error."""
    text = _text(data)
    for token in find_placeholders(text):
        kind, subtype, index = parse_placeholder(token)
        assert f"<{kind.value}:{subtype}:{index}>" == token
    try:
        parse_placeholder(text)
    except ValueError:
        return


# --- ledger records, terms file, archive entry names, configuration --------------------------


def fuzz_ledger_record(data: bytes) -> None:
    """A ledger line validates or raises ``ValidationError``; a valid one round-trips."""
    try:
        record = EgressRecord.model_validate_json(data)
    except ValidationError:
        return
    assert EgressRecord.model_validate_json(record.model_dump_json()) == record


def fuzz_terms(data: bytes) -> None:
    """A terms file yields distinct terms of the allowed length, or the declared error."""
    try:
        terms = parse_terms(_text(data), source="fuzz")
    except ConfigError:
        return
    assert len(terms) == len(set(terms))
    for term in terms:
        assert MIN_TERM_LENGTH <= len(term) <= MAX_TERM_LENGTH
        assert term == term.strip()
        assert not term.startswith("#")


@cache
def _limits() -> IngestLimits:
    return IngestLimits.from_settings(Settings().ingest)


def fuzz_archive_entry(data: bytes) -> None:
    """An entry name becomes safe relative parts or is refused; a link target never panics."""
    name, _, target = _text(data).partition("\x00->")
    try:
        parts = entry_parts(name, _limits())
    except UnsafeArchiveEntry:
        return
    for part in parts:
        assert part not in {"", ".", ".."}
        assert not {"/", "\\", "\x00", ":"} & set(part)
    assert isinstance(link_escapes(parts, target, relative_to_entry=True), bool)


def fuzz_config(data: bytes) -> None:
    """A configuration file parses and validates, or raises a configuration or validation error."""
    try:
        document = parse_toml_bytes(data, Path("fuzz.toml"))
        Settings.model_validate(document.data)
    except (ConfigError, ValidationError):
        return


TARGETS: Final[dict[str, Target]] = {
    "sarif": fuzz_sarif,
    "renamer_python": fuzz_renamer_python,
    "renamer_javascript": fuzz_renamer_javascript,
    "restore": fuzz_restore,
    "placeholder": fuzz_placeholder,
    "ledger_record": fuzz_ledger_record,
    "terms": fuzz_terms,
    "archive_entry": fuzz_archive_entry,
    "config": fuzz_config,
}
SEEDS: Final[dict[str, tuple[bytes, ...]]] = {
    "sarif": (
        b'{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]}',
        b'{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x", "rules": [{"id": "r"}]}},'
        b' "results": [{"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation":'
        b' {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 2}}}]}]}]}',
    ),
    "renamer_python": (
        b"import os\n\ndef settle(ledger, amount=1):\n    total = ledger + amount\n"
        b"    return os.path.join(str(total), f'{ledger!r}')\n",
    ),
    "renamer_javascript": (
        b"const fs = require('fs');\nfunction settle(ledger, amount = 1) {\n"
        b"  const { total, rows } = ledger;\n  return { total, rows, amount: `${amount}` };\n}\n",
    ),
    "restore": (b"fn_1 reads var_2. Then fn_1 calls var_3. The <SECRET:aws_key:1> is used.",),
    "placeholder": (b"<SECRET:aws_key:1> and <PII:email:2> and <TERM:x:0>",),
    "ledger_record": (b'{"seq": 1, "outcome": "sent"}',),
    "terms": (b"# project words\nKavachBank\nledger_sync\n\nKavachBank\n",),
    "archive_entry": (b"src/app.py", b"a/./b/../c", b"lib/link\x00->../../etc"),
    "config": (b'[scan]\njobs = 2\n[llm]\ndefault_provider = "mock"\n', b"[[broken"),
}
