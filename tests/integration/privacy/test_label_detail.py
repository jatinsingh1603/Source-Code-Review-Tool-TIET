"""What a placeholder says to a provider, in whole scans of one small project.

The mock provider is given a trust tier and answers as a reader of the payload would: it repeats
the placeholders it was shown. So the tests see what left, what was refused and what the client
reads afterwards.
"""

import json
import re
import socket
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.config.paths import user_config_file
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.models.finding import Finding
from codekavach.core.models.payload import find_placeholders
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.llm.providers.base import PreparedRequest, RawResponse
from codekavach.llm.providers.mock import MockProvider, verdict_for
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.inspect_source import open_payload_source
from codekavach.privacy.redact.redactor import Redactor
from codekavach.report.model.build import summarise_ledger
from tests.support.ingest import SALT_HEX, stages_registry
from tests.support.synthetic import AWS_EXAMPLE_ACCESS_KEY_ID

pytestmark = pytest.mark.privacy
PASSPHRASE_VARIABLE = "CK_TEST_VAULT_PASSPHRASE"
SOURCE = f'''import sqlite3


def overdraft_row(db: sqlite3.Connection, name: str) -> list[object]:
    # the overdraft of a customer
    key = "{AWS_EXAMPLE_ACCESS_KEY_ID}"
    owner = "asha.verma@corp-mail.in"
    query = "SELECT * FROM t WHERE n = '" + name + "'"
    return db.execute(query, key, owner).fetchall()
'''  # noqa: S608 - the program under review


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
    monkeypatch.setattr(MockProvider, "respond", reader)
    yield


def reader(self: MockProvider, request: PreparedRequest) -> RawResponse:
    """A verdict that rests on what the payload shows and names its placeholders."""
    text = request.body.decode()
    cwe = tuple(int(c) for c in json.loads(text)["metadata"]["cwe"])
    shown = text[text.rindex("codekavach_payload") :]  # the prompt has examples of its own
    tokens = list(dict.fromkeys(find_placeholders(shown)))
    verdict = verdict_for(request.payload_hash, cwe).model_dump(
        mode="json", exclude={"schema_version"}
    )
    verdict |= {
        "is_vulnerable": bool(re.search(r"\+ \w+ \+", shown)),
        "confidence": "high" if any(token.startswith("<SECRET") for token in tokens) else "low",
        "reasoning": "The query is built from input. " + " ".join(f"See {t}." for t in tokens),
    }
    return RawResponse(status=200, body=json.dumps({"content": verdict}).encode())


@dataclass
class Result:
    sent: list[str]
    blocked: list[str]
    verdicts: list[tuple[bool | None, str, str]]
    shown: dict[str, set[str]]
    """The types a person reads: when inspecting, in the attestation and in the report."""


def scan(base: Path, privacy: str, tier: str, source: str = SOURCE) -> Result:
    root = base / "project"
    root.mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "app.py").write_text(source, encoding="utf-8")
    env = {
        "CODEKAVACH_HOME": str(base / "home"),
        "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
        "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
    }
    config = user_config_file(env)
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(
        '[llm]\ndefault_provider = "mock"\ntasks = ["triage"]\n'
        f'[llm.providers.mock]\nkind = "mock"\ntrust_tier = "{tier}"\n' + privacy,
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
    scan_id = outcome.scan.id
    ledger = open_reader(layout, settings=loaded.settings)
    records = list(ledger.records(scan_id))
    hashes = {r.payload_hash for r in records if r.outcome is EgressOutcome.SENT}
    payloads = open_payload_source(layout, scan_id, loaded.settings).payloads(scan_id)
    report = summarise_ledger(outcome.state_dir, scan_id, loaded.settings)
    attested = build_attestation(layout, scan_id, loaded.settings)
    store = OnDiskArtefactStore.open_existing(layout, scan_id)
    findings = store.get_list(keys.FINDINGS, Finding)
    reviews = [review for finding in findings for review in finding.provenance.llm_reviews]
    return Result(
        [t.expose() for each in sorted(hashes) if (t := ledger.payload_text(each))],
        [str(r.block_code) for r in records if r.outcome is EgressOutcome.BLOCKED],
        [(r.is_vulnerable, r.confidence.value, r.reasoning) for r in reviews],
        {
            "inspect": {ref.exact for payload in payloads for ref in payload.placeholders},
            "report": {name.split(":")[1] for name, _ in report.placeholders_by_type},
            "attestation": set(attested.placeholders_by_type),
        },
    )


L3 = '[privacy]\nlevel = "L3"\n'
L1 = """[privacy]
level = "L1"
provider_tier_levels = { local = "L1", private = "L1", public = "L3" }
"""
EXACT = "[privacy.redact]\nlabel_detail = "
TYPES = {"aws_access_key", "email"}


def labels(result: Result) -> set[str]:
    return {token.split(":")[1] for text in result.sent for token in find_placeholders(text)}


def test_a_public_provider_is_told_the_class_and_the_client_the_type(tmp_path: Path) -> None:
    result = scan(tmp_path, L3, "public")
    assert result.blocked == [] and labels(result) == {"key", "contact"}
    assert result.shown == {"inspect": TYPES, "report": TYPES, "attestation": TYPES}


def test_a_private_provider_is_told_the_type_unless_the_setting_says_otherwise(
    tmp_path: Path,
) -> None:
    assert labels(scan(tmp_path / "auto", L3, "private")) == TYPES
    told = labels(scan(tmp_path / "coarse", L3 + EXACT + '"coarse"\n', "private"))
    assert told == {"key", "contact"}


def test_a_reader_decides_the_same_and_the_client_reads_the_same_in_both_details(
    tmp_path: Path,
) -> None:
    exact = scan(tmp_path / "exact", L3 + EXACT + '"exact"\n', "public")
    coarse = scan(tmp_path / "coarse", L3 + EXACT + '"coarse"\n', "public")
    assert labels(exact) == TYPES and labels(coarse) == {"key", "contact"}
    assert (
        exact.verdicts
        == coarse.verdicts
        == [
            (
                True,
                "high",
                "The query is built from input. See the hardcoded AWS access key. See the email.",
            )
        ]
    )


def test_a_payload_with_exact_labels_never_reaches_a_public_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A defect in the redaction step is caught by the guard, which decides on its own."""
    redact = Redactor.redact

    def exact(self: Redactor, *args: Any, **kwargs: Any) -> Any:
        return redact(self, *args, **{**kwargs, "coarse": False})

    monkeypatch.setattr(Redactor, "redact", exact)
    result = scan(tmp_path, L3, "public")
    assert result.sent == [] and set(result.blocked) == {"exact_label"}


def test_a_hidden_business_word_is_restored_in_what_the_client_reads(tmp_path: Path) -> None:
    result = scan(tmp_path, L1 + 'domain_terms = ["overdraft"]\n', "private")
    assert result.sent and not any("overdraft" in text for text in result.sent)
    ((_, _, reasoning),) = result.verdicts
    assert "See overdraft." in reasoning


@pytest.mark.parametrize("tier", ["public", "private"])
def test_code_whose_names_are_the_words_of_labels_is_reviewed_and_the_names_are_hidden(
    tmp_path: Path, tier: str
) -> None:
    """The prompt and the placeholders use these words too; only the client's own are looked for."""
    source = SOURCE.replace("owner", "identifier").replace("name", "contact")
    source = source.replace("key", "password").replace("overdraft_row", "private_key")
    result = scan(tmp_path, L3, tier, source)
    assert result.blocked == [] and len(result.sent) == 1
    shown = re.sub(r"<[A-Z]+:[a-z_]+:\d+>", "", result.sent[0])
    assert not re.search(r"identifier|contact|password|private_key", shown)
