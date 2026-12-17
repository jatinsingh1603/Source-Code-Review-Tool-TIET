"""The attestation states the privacy level the scan ran at, not the one configured today."""

from __future__ import annotations

from pathlib import Path

from codekavach.config import Settings
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.ids import new_candidate_id
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.policy.records import PolicyDecisionRow
from codekavach.report.model import build_report_document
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
    attestation = build_attestation(StateLayout(tmp_path / "state"), "scan_none", LOWERED)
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
