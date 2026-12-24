"""What the attacks of the leakage evaluation may read and send again (I2, I3, I6; #282)."""

import json
import os
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.text import SanitisedText
from codekavach.eval import leakage, scanrun
from codekavach.eval.datasets.layouts import load_dataset
from codekavach.privacy.egress.recorded import (
    SEPARATOR,
    RecordedPayloadError,
    recorded_payload,
)

ORIGINAL = "harvest_quota"


class Ledger:
    """A reader over a table; a changed text keeps its old hash, as in a tampered ledger."""

    def __init__(self, texts: dict[str, str]) -> None:
        self.texts = texts

    def payload_text(self, payload_hash: str) -> SanitisedText | None:
        found = self.texts.get(payload_hash)
        return None if found is None else SanitisedText(found)


def test_only_texts_of_the_ledger_are_joined_and_in_the_order_asked() -> None:
    texts = {sha256_hex(text): text for text in ("fn_1()", "fn_2()")}
    first, second = texts
    reader: Any = Ledger(texts)
    payload = recorded_payload(reader, [second, first], PrivacyLevel.L3)
    assert payload.text.expose() == f"fn_2(){SEPARATOR}fn_1()"
    assert payload.level is PrivacyLevel.L3


@pytest.mark.parametrize("hashes", [[], ["0" * 64], ["changed"]])
def test_a_missing_or_changed_text_makes_no_payload(hashes: list[str]) -> None:
    changed = sha256_hex("fn_1()")
    reader: Any = Ledger({changed: ORIGINAL})
    asked = [changed if name == "changed" else name for name in hashes]
    with pytest.raises(RecordedPayloadError) as raised:
        recorded_payload(reader, asked, PrivacyLevel.L3)
    assert ORIGINAL not in str(raised.value)


def test_the_judge_compares_and_shows_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    root = tmp_path / "farm"
    root.mkdir()
    (root / "app.py").write_text(
        f"import os\n\n\ndef {ORIGINAL}(silo):\n    os.system('ls ' + silo)\n"
    )
    truth = {"vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 5}]}
    (root / "ground-truth.json").write_text(json.dumps({"name": "farm", **truth}))
    room = tmp_path / "work"
    room.mkdir()
    art = scanrun.scan_dataset(load_dataset(root), level="L2", provider="mock", work_dir=room)
    with leakage._attack_tools(art, None) as (judge, model):
        assert judge is not None and model is None
        [name] = [token for token in ("fn_1", "fn_2") if judge.knows(token)]
        assert judge.judge([name], lambda originals: originals == [ORIGINAL]) is True
        assert not judge.knows("fn_999") and not judge.knows(ORIGINAL)
        assert not judge.knows(f"{name} or 1=1")
        with pytest.raises(KeyError) as raised:
            judge.judge([name, "fn_999"], len)
        shown = repr(judge) + str(raised.value) + repr(art) + repr(art.live) + caplog.text
    assert ORIGINAL not in shown and art.passphrase and art.passphrase not in shown


def test_the_passphrase_of_a_scan_is_set_for_the_attack_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(scanrun.PASSPHRASE_VARIABLE, raising=False)
    with scanrun.unlocked("one"):
        with pytest.raises(RuntimeError), scanrun.unlocked("two"):
            raise RuntimeError
        assert os.environ[scanrun.PASSPHRASE_VARIABLE] == "one"
    assert scanrun.PASSPHRASE_VARIABLE not in os.environ
