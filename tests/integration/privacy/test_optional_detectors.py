"""The optional detector layers in a whole scan: what they add, and what their absence does.

The scan runs the real pipeline over a small project at L1, the level where names and strings
leave as they are written unless a detector finds them. No model or engine is installed: the name
recogniser gets a fake pipeline and the external engine a fake adapter.
"""

import socket
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.config.paths import user_config_file
from codekavach.core.models import Confidence
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import ScanOutcome, run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.detect import build
from codekavach.privacy.detect.pii import ner
from codekavach.privacy.detect.secrets.adapters import AdapterError, EngineScan, ExternalValue
from codekavach.privacy.egress.ledger import open_reader
from tests.support.ingest import SALT_HEX, stages_registry

pytestmark = pytest.mark.privacy
PASSPHRASE_VARIABLE = "CK_TEST_VAULT_PASSPHRASE"
PERSON = "Asha Verma"
VENDOR_KEY = "Zq9-client-9qZ"
SOURCE = f'''import sqlite3


def find(db: sqlite3.Connection, name: str) -> list[object]:
    # reviewed by {PERSON}
    query = "SELECT * FROM t WHERE n = '" + name + "'"
    print("{VENDOR_KEY}", "{PERSON}")
    return db.execute(query).fetchall()
'''  # noqa: S608 - the program under review


@dataclass
class Ent:
    label_: str
    start_char: int
    end_char: int


class Names:
    """A pipeline that knows one name, and one identifier it should never be shown."""

    def __call__(self, text: str) -> Any:
        ents = [
            Ent("PERSON", at, at + len(word))
            for word in (PERSON, "Connection")
            for at in range(len(text))
            if text.startswith(word, at)
        ]
        return type("Doc", (), {"ents": ents})()


class Engine:
    id = "gitleaks"

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.paths: list[str] = []

    def available(self) -> bool:
        return True

    def scan(self, paths: Any, *, workdir: Path) -> EngineScan:
        self.paths.extend(paths)
        if self.error is not None:
            raise self.error
        value = ExternalValue(VENDOR_KEY, "generic_credential", Confidence.LOW)
        return EngineScan(self.id, values=(value,))


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
    yield


@dataclass
class Result:
    outcome: ScanOutcome
    rows: dict[str, str]
    sent: list[str]
    codes: set[str]


def scan(base: Path, detect: str) -> Result:
    root = base / "project"
    root.mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "app.py").write_text(SOURCE, encoding="utf-8")
    (root / "keys").mkdir()
    (root / "keys" / "held.py").write_text("x = 1\n", encoding="utf-8")
    env = {
        "CODEKAVACH_HOME": str(base / "home"),
        "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
        "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
        "CODEKAVACH_PRIVACY__LEVEL": "L1",
    }
    config = user_config_file(env)
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(
        '[privacy]\nnever_send = ["keys/**"]\n[llm]\ndefault_provider = "mock"\n'
        'tasks = ["triage"]\n[privacy.detect]\n' + detect,
        encoding="utf-8",
    )
    loaded = load_settings(target=root, env=env)
    outcome = run_scan(
        loaded,
        str(root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(
            "ingest", "parse", "analyse-rules", "aggregate", "privacy-prepare", "llm-review",
            "restore", "rate",
        ),
        persist=False,
    )  # fmt: skip
    layout = StateLayout(outcome.state_dir)
    store = OnDiskArtefactStore.open_existing(layout, outcome.scan.id)
    reader = open_reader(layout, settings=loaded.settings)
    hashes = {
        record.payload_hash
        for record in reader.records(outcome.scan.id)
        if record.outcome is EgressOutcome.SENT
    }
    sent = [text.expose() for each in sorted(hashes) if (text := reader.payload_text(each))]
    return Result(
        outcome,
        dict(store.get(keys.DISCLOSURE, DisclosureRows).rows),
        sent,
        {
            item.error_code
            for item in outcome.result.item_failures
            if item.stage == "privacy-prepare"
        },
    )


@pytest.fixture
def model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ner, "ner_status", lambda model=ner.DEFAULT_MODEL: "ready")
    monkeypatch.setattr(build, "NerDetector", lambda: ner.NerDetector(loader=lambda model: Names()))


def test_without_the_layers_the_name_and_the_unknown_key_leave_at_l1(tmp_path: Path) -> None:
    result = scan(tmp_path, "")
    assert result.sent and all(PERSON in text and VENDOR_KEY in text for text in result.sent)
    assert result.rows["detector_ner"] == "off"


def test_the_recogniser_takes_names_out_of_strings_and_comments(
    model: None, tmp_path: Path
) -> None:
    result = scan(tmp_path, 'ner = "required"\n')
    assert result.sent and not any(PERSON in text for text in result.sent)
    assert all("<PII:person_name:" in text for text in result.sent)
    assert all("sqlite3.Connection" in text for text in result.sent)  # an identifier is not prose
    assert result.rows["detector_ner"] == "ready"


@pytest.mark.parametrize(
    "detect", ['ner = "required"\n', 'external = ["gitleaks"]\nexternal_required = true\n']
)
def test_a_required_layer_that_is_missing_sends_nothing_and_keeps_the_findings(
    detect: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ner, "module_present", lambda name: False)
    monkeypatch.setattr(build, "external_engine", lambda name: Engine(AdapterError("no")))
    result = scan(tmp_path, detect)
    assert result.sent == []
    assert result.codes == {"privacy_detector_unavailable"}
    assert result.outcome.scan.summary is not None
    assert result.outcome.scan.summary.findings_total > 0


def test_a_layer_that_is_only_asked_for_is_named_and_the_scan_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ner, "module_present", lambda name: False)
    result = scan(tmp_path, 'ner = "on"\n')
    assert result.sent
    assert result.rows["detector_ner"] == "library missing"
    assert DisclosureRows(rows=tuple(result.rows.items())).detector_gaps() == (
        ("ner", "library missing"),
    )


def test_an_external_engine_reads_only_what_may_be_sent_and_its_find_is_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = Engine()
    monkeypatch.setattr(build, "external_engine", lambda name: engine)
    result = scan(tmp_path, 'external = ["gitleaks"]\n')
    assert engine.paths == ["app.py"]
    assert result.sent and not any(VENDOR_KEY in text for text in result.sent)
    assert result.rows["detector_gitleaks_values"] == "1"
