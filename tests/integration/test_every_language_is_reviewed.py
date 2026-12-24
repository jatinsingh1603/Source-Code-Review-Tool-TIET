"""A finding in every supported language reaches the model, and no planted text does (I6, #253).

``tests/fixtures/privacy_languages`` has one file per language, each with a rule finding and with
synthetic client text in every place its grammar has for it. The default rule pack finds them. The
scan runs through the real stages with the mock provider and refuses sockets. For each language and
level the model must return a verdict, and the ledger, which holds exactly what was sent, must hold
none of the text. L1 keeps names in clear by definition, so there only the secret must be gone.

Where code cannot be made safe to send, nothing of it is sent and the scan says so: every code
finding has a payload or a reason that the command line and the report print.
"""

import re
import shutil
import socket
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

from codekavach.cli.scan import to_cli_result
from codekavach.config import LoadedConfig, Settings, load_settings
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
from codekavach.privacy.detect.mask import blank_own_placeholders
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.slicing.languages import SHAPES
from codekavach.privacy.stages import PrivacyPrepareStage
from codekavach.report.model.scope import NOT_REVIEWED_LABELS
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
        self.loaded: LoadedConfig
        self.level = level
        self.outcome: ScanOutcome
        self.settings: Settings
        self.payloads: list[SanitisedPayload] = []
        self.candidates: dict[str, Candidate] = {}
        self.verdicts: list[CandidateVerdict] = []


LEVELS = (PrivacyLevel.L1, PrivacyLevel.L2, PrivacyLevel.L3, PrivacyLevel.L4)
# One listed term for each language that is a keyword of its grammar, so nothing can replace it.
KEYWORDS = ("return", "import")


@pytest.fixture(scope="module", params=LEVELS, ids=str)
def reviewed(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Reviewed]:
    yield from _review(tmp_path_factory, request.param, ())


@pytest.fixture(scope="module", params=LEVELS, ids=str)
def refused(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Reviewed]:
    """The same scan with listed terms that no level with code can hide."""
    yield from _review(tmp_path_factory, request.param, KEYWORDS)


def _review(
    tmp_path_factory: pytest.TempPathFactory, level: PrivacyLevel, terms: tuple[str, ...]
) -> Iterator[Reviewed]:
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
                "privacy": {"level": level.value, "domain_terms": list(terms)},
            },
        )
        result.loaded, result.settings = loaded, loaded.settings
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


def test_a_code_finding_that_is_not_sent_is_reported_with_its_reason(refused: Reviewed) -> None:
    result = refused.outcome.result
    failures = {
        str(item.item_id): item.error_code
        for item in result.item_failures
        if item.stage == "privacy-prepare"
    }
    code = {key for key, c in refused.candidates.items() if c.kind is not CandidateKind.SECRET}
    sent = {str(payload.candidate_id) for payload in refused.payloads}
    assert code <= sent | set(failures)
    assert not sent & set(failures)
    withheld = Counter(failures[key] for key in code - sent)
    if refused.level in (PrivacyLevel.L2, PrivacyLevel.L3):
        assert withheld  # ``return`` is a keyword of these languages, and code that has it stays
    assert set(withheld) <= set(NOT_REVIEWED_LABELS)  # the report has words for the reason
    assert to_cli_result(refused.outcome).not_prepared == dict(withheld)
    for payload in refused.payloads:
        text = blank_own_placeholders(payload.text.expose())
        if refused.level is not PrivacyLevel.L4:  # closed vocabularies only: none is the client's
            assert not re.search(r"return|import", text, re.IGNORECASE)


def test_a_word_that_is_a_part_of_a_keyword_keeps_nothing_from_review(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """``port`` in ``import`` and ``turn`` in ``return``: the prepare stage and the guard agree."""
    for result in _review(tmp_path_factory, PrivacyLevel.L3, ("port", "turn", "name", "face")):
        code = {key for key, c in result.candidates.items() if c.kind is not CandidateKind.SECRET}
        assert {str(verdict.candidate_id) for verdict in result.verdicts} == code


def test_no_planted_text_is_in_the_ledger(reviewed: Reviewed) -> None:
    layout = StateLayout(reviewed.outcome.state_dir)
    reader = open_reader(layout, settings=reviewed.settings)
    sent = [
        text.expose()
        for record in reader.records()
        if (text := reader.payload_text(record.payload_hash)) is not None
    ]
    assert len(sent) >= len(SHAPES)
    if reviewed.level is PrivacyLevel.L1:
        assert_no_terms_in_ledger(reader, PLANTED[-1:])
        return
    assert_no_terms_in_ledger(reader, PLANTED)
    assert not [body for body in sent if _OWN_NUMBER.search(body)]


def test_every_payload_is_code_that_parses(reviewed: Reviewed) -> None:
    levels = {p.level for p in reviewed.payloads}
    assert levels == {reviewed.level}
    if reviewed.level in (PrivacyLevel.L1, PrivacyLevel.L4):
        return  # code with placeholders where a value was, or facts and a question
    for payload in reviewed.payloads:
        language: Language = reviewed.candidates[str(payload.candidate_id)].language
        parsed = parse("payload", language, payload.text.expose())
        assert parsed.error_count == 0, language
