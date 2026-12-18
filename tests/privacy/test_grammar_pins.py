"""The grammar each renamer is written against is recorded, and a change fails loudly (E28-02).

Node types change between grammar releases and break renaming rules silently. The golden file
``tests/golden/privacy/grammar_pins.json`` records, per supported language, the pinned version,
the grammar's ABI version and its node-type and field counts. A difference fails with the
instruction below; rewrite the record with ``CODEKAVACH_UPDATE_GOLDEN=1`` only after following it.
"""

import json
import os
from pathlib import Path

import pytest

from codekavach.parsing.loader import GRAMMAR_PINS, grammar_version, load_language, pack_version

pytestmark = pytest.mark.privacy

RECORD = Path(__file__).resolve().parents[1] / "golden" / "privacy" / "grammar_pins.json"
INSTRUCTION = (
    "a tree-sitter grammar changed under the renamers: run tests/privacy/test_renamer_fuzz.py "
    "under the nightly hypothesis profile, review every renamer and classifier query for the "
    "changed node types, then rewrite the record with CODEKAVACH_UPDATE_GOLDEN=1"
)


def fingerprint() -> dict[str, dict[str, object]]:
    """Per language: the pin, the ABI version, the node-type count and the field count."""
    found: dict[str, dict[str, object]] = {}
    for language in sorted(GRAMMAR_PINS, key=lambda item: item.value):
        grammar = load_language(language)
        found[language.value] = {
            "pin": grammar_version(language),
            "abi_version": grammar.abi_version,
            "node_kinds": grammar.node_kind_count,
            "fields": grammar.field_count,
        }
    return found


def test_the_grammars_match_the_record() -> None:
    current = fingerprint()
    if os.environ.get("CODEKAVACH_UPDATE_GOLDEN") and not os.environ.get("CI"):
        RECORD.parent.mkdir(parents=True, exist_ok=True)
        RECORD.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    recorded: dict[str, dict[str, object]] = json.loads(RECORD.read_text(encoding="utf-8"))
    changed = sorted(
        name for name in current.keys() | recorded.keys() if current.get(name) != recorded.get(name)
    )
    assert not changed, f"{INSTRUCTION} (changed: {changed})"


def test_the_installed_pack_is_the_pinned_one() -> None:
    assert {grammar_version(language) for language in GRAMMAR_PINS} == {pack_version()}, INSTRUCTION


def test_a_changed_grammar_fails_with_the_instruction(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded = json.loads(RECORD.read_text(encoding="utf-8"))
    recorded["python"]["node_kinds"] = -1
    monkeypatch.setattr(json, "loads", lambda _text: recorded)
    monkeypatch.delenv("CODEKAVACH_UPDATE_GOLDEN", raising=False)
    with pytest.raises(AssertionError, match="test_renamer_fuzz"):
        test_the_grammars_match_the_record()
