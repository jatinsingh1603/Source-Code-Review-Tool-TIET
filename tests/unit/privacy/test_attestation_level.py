"""The attestation states the privacy level the scan ran at, not the one configured today."""

from __future__ import annotations

from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.disclosure import PayloadStub
from codekavach.core.models.egress import TokenCounts
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.ids import new_candidate_id, new_payload_id
from codekavach.core.models.text import SanitisedText
from codekavach.core.models.timeutil import utc_now
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.egress.ledger import EgressDraft, open_writer
from codekavach.privacy.policy.records import PolicyDecisionRow, WithheldCode
from codekavach.report.model import build_report_document
from codekavach.report.render.html import render_html
from tests.support.factories import make_scan

# The settings of today: the scan ran at L3 when L1 was not yet configured.
LOWERED = Settings.model_validate({"privacy": {"level": "L1", "min_level": "L1"}})


def _stored_scan(tmp_path: Path, level: PrivacyLevel) -> tuple[StateLayout, str]:
    layout = StateLayout(tmp_path / "state")
    scan = make_scan(privacy_level=level)
    OnDiskArtefactStore(layout, scan.id).put(keys.SCAN_RECORD, scan)
    return layout, scan.id


def test_the_attestation_reads_the_level_from_the_scan_record(tmp_path: Path) -> None:
    layout, scan_id = _stored_scan(tmp_path, PrivacyLevel.L3)
    attestation = build_attestation(layout, scan_id, LOWERED)
    assert attestation.level == "L3"
    assert "privacy level L3" in attestation.attestation_text


def test_an_explicit_level_still_wins(tmp_path: Path) -> None:
    layout, scan_id = _stored_scan(tmp_path, PrivacyLevel.L3)
    attestation = build_attestation(layout, scan_id, LOWERED, level=PrivacyLevel.L2)
    assert attestation.level == "L2"


def test_a_scan_with_no_record_falls_back_to_the_settings(tmp_path: Path) -> None:
    layout, scan_id = StateLayout(tmp_path / "state"), make_scan().id
    OnDiskArtefactStore(layout, scan_id).put(keys.POLICY_DECISIONS, [_row(None)])
    attestation = build_attestation(layout, scan_id, LOWERED)
    assert attestation.level == "L1"


def test_the_report_states_the_scan_level() -> None:
    document = build_report_document(make_scan(privacy_level=PrivacyLevel.L3), [], LOWERED)
    attestation = document.privacy_attestation
    assert attestation is not None
    assert attestation.default_level == "L3"


def test_candidates_at_l4_are_named_as_failed_closed(tmp_path: Path) -> None:
    layout, scan_id = _stored_scan(tmp_path, PrivacyLevel.L4)
    rows = [
        PolicyDecisionRow(
            candidate_id=new_candidate_id(),
            level=PrivacyLevel.L4,
            withheld=True,
            rule_key="default:",
            policy_hash="0" * 64,
            block_code="level_unavailable",
        )
        for _ in range(2)
    ]
    OnDiskArtefactStore(layout, scan_id).put(keys.POLICY_DECISIONS, rows)
    text = build_attestation(layout, scan_id, LOWERED).attestation_text
    assert "2 withheld by policy (2 of them at L4" in text
    assert "failed closed" in text


def _row(code: WithheldCode | None) -> PolicyDecisionRow:
    return PolicyDecisionRow(
        candidate_id=new_candidate_id(),
        level=PrivacyLevel.L1,
        withheld=code is not None,
        rule_key="default:",
        policy_hash="0" * 64,
        block_code=code,
    )


def _stub(level: PrivacyLevel) -> PayloadStub:
    return PayloadStub(
        id=new_payload_id(),
        candidate_id=new_candidate_id(),
        slice_id=None,
        level=level,
        pseudonym_count=0,
        payload_hash="a" * 64,
    )


@pytest.mark.parametrize(("level", "retained"), [(PrivacyLevel.L1, True), (PrivacyLevel.L2, False)])
def test_never_send_paths_and_retained_comments_are_stated(
    tmp_path: Path, level: PrivacyLevel, retained: bool
) -> None:
    layout, scan_id = _stored_scan(tmp_path, level)
    store = OnDiskArtefactStore(layout, scan_id)
    store.put(keys.POLICY_DECISIONS, [_row("policy_never_send"), _row(None)])
    store.put(keys.PAYLOAD_INDEX, [_stub(level)])
    attestation = build_attestation(layout, scan_id, LOWERED)
    assert attestation.never_send == 1
    assert attestation.comments_retained is retained
    assert "1 candidate(s) were on never-send paths." in attestation.attestation_text
    assert ("comments_retained" in attestation.attestation_text) is retained
    assert "src/" not in attestation.attestation_text  # counts only, no per-file listing


def test_the_attestation_and_the_report_name_an_intermediary(tmp_path: Path) -> None:
    settings = Settings.model_validate({"llm": {"default_provider": "agentrouter"}})
    layout, scan_id = _stored_scan(tmp_path, PrivacyLevel.L3)
    attestation = build_attestation(layout, scan_id, settings)
    processor = "AgentRouter receives every payload in addition to the vendor of the model"
    assert processor in str(attestation.to_api()["provider_terms"])
    assert f"Provider agentrouter: Intermediary: {processor}" in attestation.attestation_text
    scan = make_scan(privacy_level=PrivacyLevel.L3, provider="agentrouter")
    document = build_report_document(scan, [], settings)
    assert document.privacy_attestation is not None
    assert processor in str(document.privacy_attestation.provider_terms)
    assert processor in render_html(document)


def test_a_mock_scan_names_no_recipient(tmp_path: Path) -> None:
    settings = Settings.model_validate({"llm": {"default_provider": "mock"}})
    layout, scan_id = _stored_scan(tmp_path, PrivacyLevel.L3)
    attestation = build_attestation(layout, scan_id, settings)
    assert attestation.provider_terms is None
    assert "Provider mock" not in attestation.attestation_text


def _sent_by(layout: StateLayout, scan_id: str, provider: str) -> None:
    """One ledgered request of ``scan_id`` to ``provider``."""
    body = SanitisedText("def fn_1(): pass")
    ledger = open_writer(layout.root, encrypt_at_rest=False, settings=LOWERED)
    ledger.append(
        EgressDraft(
            timestamp=utc_now(),
            scan_id=scan_id,
            candidate_id=None,
            provider=provider,
            model="m-1",
            task="triage",
            level=PrivacyLevel.L3,
            payload_hash=sha256_hex(body.expose()),
            token_counts=TokenCounts(prompt=1),
            outcome=EgressOutcome.SENT,
        ),
        body,
    )


@pytest.mark.parametrize(
    ("provider", "tier"),
    [("claude", "public"), ("lab", "private"), ("removed", "public"), ("mock", "local")],
)
def test_the_tier_is_that_of_the_provider_in_the_ledger(
    tmp_path: Path, provider: str, tier: str
) -> None:
    """Attested later, with ``auto`` or another provider selected, a scan does not turn local."""
    configured = {
        "claude": {"preset": "anthropic", "model": "m-1"},
        "lab": {
            "kind": "ollama", "model": "m-1", "base_url": "http://10.0.0.5:11434",
            "trust_tier": "private", "allow_insecure_http": True,
        },
    }  # fmt: skip
    settings = Settings.model_validate(
        {"llm": {"default_provider": "mock", "providers": configured}}
    )
    layout, scan_id = _stored_scan(tmp_path, PrivacyLevel.L3)
    _sent_by(layout, scan_id, provider)
    attestation = build_attestation(layout, scan_id, settings)
    assert (attestation.provider, attestation.provider_tier) == (provider, tier)
    inside = "inside the trust boundary" in attestation.attestation_text
    assert inside is (tier == "local")
    scan = make_scan(privacy_level=PrivacyLevel.L3, provider=provider)
    report = build_report_document(scan, [], settings).privacy_attestation
    assert report is not None and report.provider_is_local is (tier == "local")
