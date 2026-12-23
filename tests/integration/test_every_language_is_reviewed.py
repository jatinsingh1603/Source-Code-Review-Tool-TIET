"""A finding in every supported language reaches the model, and no planted text does (I6, #253).

``tests/fixtures/privacy_languages`` has one file per language, each with a rule finding and with
synthetic client text in every place its grammar has for it. The default rule pack finds most of
them; ``rules`` holds one rule for each language it does not cover. The scan runs through the real
stages with the mock provider and refuses sockets. For each language and level the model must
return a verdict, and the ledger, which holds exactly what was sent, must hold none of the text.
"""

import re
import shutil
import socket
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

from codekavach.config import Settings, load_settings
from codekavach.core.models import Candidate, CandidateKind, Language, PrivacyLevel
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import CandidateVerdict
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.runner import ScanOutcome, run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.parsing import parse
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.slicing.languages import SHAPES
from codekavach.privacy.stages import PrivacyPrepareStage
from tests.support.ingest import SALT_HEX, stages_registry
from tests.support.ledger_terms import assert_no_terms_in_ledger

PROJECT = Path(__file__).parents[1] / "fixtures" / "privacy_languages"
PLANTED = tuple((PROJECT / "planted.txt").read_text(encoding="utf-8").split())
STAGES = (
    "ingest",
    "parse",
    "analyse-secrets",
    "analyse-rules",
    "analyse-taint",
    "aggregate",
    "privacy-prepare",
    "llm-review",
    "restore",
    "rate",
)
PASSPHRASE_VARIABLE = "CK_TEST_VAULT_PASSPHRASE"
_OWN_NUMBER = re.compile(r"73[ _,.']?125")


class Reviewed:
    """What one scan sent and what came back."""

    def __init__(self, level: PrivacyLevel) -> None:
        self.level = level
        self.outcome: ScanOutcome
        self.settings: Settings
        self.payloads: list[SanitisedPayload] = []
        self.candidates: dict[str, Candidate] = {}
        self.verdicts: list[CandidateVerdict] = []


@pytest.fixture(scope="module", params=[PrivacyLevel.L2, PrivacyLevel.L3, PrivacyLevel.L4], ids=str)
def reviewed(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Reviewed]:
    level: PrivacyLevel = request.param
    base = tmp_path_factory.mktemp(f"languages-{level.value}")
    root = base / "project"
    shutil.copytree(PROJECT / "src", root / "src")
    (root / ".git").mkdir()
    result = Reviewed(level)
    original = PrivacyPrepareStage.run

    def spy(self: PrivacyPrepareStage, ctx: RunContext) -> None:
        original(self, ctx)
        payloads = ctx.artefacts.get_object(keys.PAYLOADS_SANITISED)
        assert isinstance(payloads, list)
        result.payloads = list(payloads)
        found = ctx.artefacts.get_list(keys.CANDIDATES, Candidate)
        result.candidates = {str(c.id): c for c in found}

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(PrivacyPrepareStage, "run", spy)
        patch.setattr(socket.socket, "connect", refuse)
        patch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
        loaded = load_settings(
            target=root,
            env={
                "CODEKAVACH_HOME": str(base / "home"),
                "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
                "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
            },
            cli_overrides={
                "llm": {"tasks": ["triage"]},
                "privacy": {"level": level.value},
                "engines": {"rule_paths": [str(PROJECT / "rules" / "mit")]},
            },
        )
        result.settings = loaded.settings
        result.outcome = run_scan(
            loaded,
            str(root),
            salt=ScanSalt.from_hex(SALT_HEX),
            registry=stages_registry(*STAGES),
            persist=False,
        )
        store = OnDiskArtefactStore.open_existing(
            StateLayout(result.outcome.state_dir), result.outcome.scan.id
        )
        result.verdicts = store.get_list(keys.VERDICTS_RAW, CandidateVerdict)
        yield result


def test_every_language_gets_a_verdict(reviewed: Reviewed) -> None:
    by_language = Counter(
        reviewed.candidates[str(verdict.candidate_id)].language for verdict in reviewed.verdicts
    )
    assert set(by_language) == set(SHAPES)


def test_every_code_finding_is_sent(reviewed: Reviewed) -> None:
    run = next(r for r in reviewed.outcome.result.stage_runs if r.stage == "privacy-prepare")
    failed = {
        str(item.item_id): item.error_code
        for item in reviewed.outcome.result.item_failures
        if item.stage == run.stage
    }
    code = {key for key, c in reviewed.candidates.items() if c.kind is not CandidateKind.SECRET}
    assert {key: failed[key] for key in code if key in failed} == {}
    assert {str(p.candidate_id) for p in reviewed.payloads} == code


def test_no_planted_text_is_in_the_ledger(reviewed: Reviewed) -> None:
    layout = StateLayout(reviewed.outcome.state_dir)
    reader = open_reader(layout, settings=reviewed.settings)
    sent = [
        text.expose()
        for record in reader.records()
        if (text := reader.payload_text(record.payload_hash)) is not None
    ]
    assert len(sent) >= len(SHAPES)
    assert_no_terms_in_ledger(reader, PLANTED)
    assert not [body for body in sent if _OWN_NUMBER.search(body)]


def test_every_payload_is_code_that_parses(reviewed: Reviewed) -> None:
    levels = {p.level for p in reviewed.payloads}
    assert levels == {reviewed.level}
    if reviewed.level is PrivacyLevel.L4:
        return  # facts and a question, no code
    for payload in reviewed.payloads:
        language: Language = reviewed.candidates[str(payload.candidate_id)].language
        parsed = parse("payload", language, payload.text.expose())
        assert parsed.error_count == 0, language
