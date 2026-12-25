"""A ledger that is absent, cut or deleted is never attested as verified (privacy attestation).

The chain walk alone cannot see a deleted ledger: a chain of no entries has no broken link. The
attestation, the report and ``privacy ledger verify`` therefore compare the entries with what the
scan's own stored records say was sent.
"""

from datetime import timedelta
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.disclosure import PayloadStub
from codekavach.core.models.egress import EgressRecord, TokenCounts
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel, ScanStatus
from codekavach.core.models.ids import new_candidate_id, new_payload_id, new_scan_id, new_slice_id
from codekavach.core.models.scan import Scan
from codekavach.core.models.summary import EgressTotals
from codekavach.core.models.text import SanitisedText
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.attestation import Attestation, UnknownScanError, build_attestation
from codekavach.privacy.chain import (
    ENTRIES_MISSING,
    PAYLOAD_CHANGED,
    PAYLOAD_UNRECORDED,
    RECORDED_ENTRY_MISSING,
    RESPONSES_MISSING,
    check_chain,
)
from codekavach.privacy.egress.ledger import EgressDraft, open_reader, open_writer
from codekavach.report.model.build import summarise_ledger
from tests.support.cli import run_cli
from tests.support.factories import FIXED_NOW, make_scan

pytestmark = pytest.mark.privacy

SETTINGS = Settings()


def _text(index: int) -> str:
    return f"def fn_{index}(param_{index}):\n    return param_{index}\n"


def _stored(
    layout: StateLayout,
    *,
    sent: int,
    outcome: EgressOutcome = EgressOutcome.SENT,
    finished: bool = True,
    answered: bool = False,
    encrypted: Settings | None = None,
) -> Scan:
    """A stored scan with ``sent`` ledger entries, its payload stubs and its own summary."""
    scan = make_scan(id=new_scan_id(), privacy_level=PrivacyLevel.L3)
    if sent:
        writer = open_writer(
            layout.root,
            encrypt_at_rest=encrypted is not None,
            key_source="passphrase",
            settings=encrypted,
        )
        for index in range(sent):
            request = writer.append(
                EgressDraft(
                    timestamp=FIXED_NOW + timedelta(seconds=index),
                    scan_id=scan.id,
                    candidate_id=None,
                    provider="mock",
                    model="mock-1",
                    task="triage",
                    level=PrivacyLevel.L3,
                    payload_hash=sha256_hex(_text(index)),
                    token_counts=TokenCounts(prompt=10),
                    outcome=outcome,
                ),
                SanitisedText(_text(index)),
            )
            if answered:
                writer.append(
                    EgressDraft(
                        timestamp=FIXED_NOW + timedelta(seconds=index),
                        scan_id=scan.id,
                        candidate_id=None,
                        provider="mock",
                        model="mock-1",
                        task="triage",
                        level=PrivacyLevel.L3,
                        payload_hash=sha256_hex(_text(index)),
                        token_counts=TokenCounts(prompt=10, completion=5),
                        outcome=EgressOutcome.COMPLETED,
                        ref_seq=request.seq,
                    )
                )
    if finished:
        assert scan.summary is not None
        totals = EgressTotals.from_records(open_reader(layout).records(scan.id))
        scan = scan.evolve(summary=scan.summary.evolve(egress=totals))
    else:
        scan = scan.evolve(status=ScanStatus.RUNNING, finished_at=None, summary=None)
    store = OnDiskArtefactStore(layout, scan.id)
    store.put(keys.SCAN_RECORD, scan)
    store.put(
        keys.PAYLOAD_INDEX,
        [
            PayloadStub(id=new_payload_id(), candidate_id=new_candidate_id(),
                        slice_id=new_slice_id(), level=PrivacyLevel.L3, pseudonym_count=1,
                        payload_hash=sha256_hex(_text(index)))
            for index in range(sent)
        ],
    )  # fmt: skip
    return scan


@pytest.fixture
def layout(tmp_path: Path) -> StateLayout:
    return StateLayout(tmp_path / "project" / ".codekavach")


def _chain(layout: StateLayout) -> Path:
    return layout.root / "ledger" / "chain.ndjson"


def _cut(layout: StateLayout, keep: int) -> None:
    lines = _chain(layout).read_bytes().splitlines(keepends=True)
    _chain(layout).write_bytes(b"".join(lines[:keep]))


def _attest(layout: StateLayout, scan: Scan) -> Attestation:
    return build_attestation(layout, scan.id, SETTINGS)


def test_an_intact_ledger_is_verified_and_scored(layout: StateLayout) -> None:
    made = _attest(layout, _stored(layout, sent=3))
    assert (made.chain_ok, made.chain_status, made.ledger_entries) == (True, "verified", 3)
    assert made.privacy_score is not None
    assert "Ledger chain: verified (3 entries, 3 of this scan)" in made.attestation_text


def test_a_scan_that_sent_nothing_is_not_checked_and_has_no_score(layout: StateLayout) -> None:
    made = _attest(layout, _stored(layout, sent=0))
    assert (made.chain_ok, made.chain_status) == (None, "not_checked")
    assert made.privacy_score is None
    assert "Ledger chain: not checked" in made.attestation_text
    assert "verified" not in made.attestation_text
    assert "/100" not in made.attestation_text
    api = made.to_api()
    assert (api["chain_ok"], api["chain_status"], api["privacy_score"]) == (
        None, "not_checked", None)  # fmt: skip


def test_a_deleted_chain_is_broken(layout: StateLayout) -> None:
    scan = _stored(layout, sent=3)
    _chain(layout).unlink()
    made = _attest(layout, scan)
    assert (made.chain_ok, made.chain_status) == (False, "broken")
    assert made.privacy_score is not None and made.privacy_score <= 50
    assert "NOT verified, the scan's own record counts more requests" in made.attestation_text
    report = summarise_ledger(layout.root, scan.id, SETTINGS)
    assert report.chain_ok is False
    assert report.chain_detail is not None and "more requests" in report.chain_detail


def test_entries_cut_off_the_end_are_missed_by_the_walk_and_found_here(layout: StateLayout) -> None:
    scan = _stored(layout, sent=3)
    _cut(layout, keep=2)
    assert open_reader(layout).verify_chain().ok
    check = check_chain(layout, (scan.id,), SETTINGS)
    assert (check.ok, check.reason, check.entries) == (False, ENTRIES_MISSING, 2)


def test_a_response_cut_off_the_end_is_found(layout: StateLayout) -> None:
    # Every request is still there, so neither the request counts nor the stored payloads tell.
    scan = _stored(layout, sent=2, answered=True)
    assert check_chain(layout, (scan.id,), SETTINGS).ok
    _cut(layout, keep=3)
    check = check_chain(layout, (scan.id,), SETTINGS)
    assert (check.ok, check.reason, check.entries) == (False, RESPONSES_MISSING, 3)


def test_a_dry_run_whose_chain_is_deleted_is_found_by_its_stored_payloads(
    layout: StateLayout,
) -> None:
    # A dry run counts no request as sent, so only the stored payload bodies tell.
    scan = _stored(layout, sent=2, outcome=EgressOutcome.NOT_SENT_DRY_RUN)
    assert check_chain(layout, (scan.id,), SETTINGS).ok
    _chain(layout).unlink()
    assert check_chain(layout, (scan.id,), SETTINGS).reason == PAYLOAD_UNRECORDED


def test_one_interrupted_append_of_an_unfinished_scan_is_not_an_accusation(
    layout: StateLayout,
) -> None:
    scan = _stored(layout, sent=3, finished=False)
    _cut(layout, keep=2)
    assert check_chain(layout, (scan.id,), SETTINGS).ok
    _cut(layout, keep=1)
    assert check_chain(layout, (scan.id,), SETTINGS).reason == PAYLOAD_UNRECORDED


def test_another_scan_with_an_empty_share_of_an_intact_ledger_is_verified(
    layout: StateLayout,
) -> None:
    _stored(layout, sent=2)
    made = _attest(layout, _stored(layout, sent=0))
    assert made.chain_status == "verified"
    assert "(2 entries, 0 of this scan)" in made.attestation_text


def test_an_unknown_scan_is_refused(layout: StateLayout) -> None:
    _stored(layout, sent=1)
    with pytest.raises(UnknownScanError):
        build_attestation(layout, new_scan_id(), SETTINGS)
    with pytest.raises(UnknownScanError):
        build_attestation(StateLayout(layout.root.parent / "empty"), new_scan_id(), SETTINGS)


def test_privacy_ledger_verify_fails_on_a_deleted_chain(layout: StateLayout) -> None:
    project = layout.root.parent
    project.mkdir(parents=True)
    (project / ".git").mkdir()
    _stored(layout, sent=0)
    empty = run_cli(["privacy", "ledger", "verify", str(project)], cwd=project)
    assert (empty.exit_code, "intact" in empty.stdout) == (0, False)
    assert "nothing to verify: the ledger has 0 records" in empty.stdout
    _stored(layout, sent=2)
    assert run_cli(["privacy", "ledger", "verify", str(project)], cwd=project).exit_code == 0
    _chain(layout).unlink()
    gone = run_cli(["privacy", "ledger", "verify", str(project)], cwd=project)
    assert gone.exit_code == 3
    assert "ledger was deleted" in gone.stderr


def test_a_rewritten_chain_no_longer_holds_the_entry_the_scan_recorded(
    layout: StateLayout,
) -> None:
    scan = _stored(layout, sent=2)
    summary = scan.summary
    assert summary is not None and summary.egress.last_seq == 2
    chain = [
        EgressRecord.model_validate_json(line) for line in _chain(layout).read_bytes().splitlines()
    ]
    rewritten: list[EgressRecord] = []
    for record in chain:
        fields = {
            name: getattr(record, name)
            for name in type(record).model_fields
            if name not in {"seq", "prev_hash", "entry_hash", "schema_version"}
        }
        prev = rewritten[-1] if rewritten else None
        rewritten.append(EgressRecord.seal(prev=prev, **{**fields, "model": "another"}))
    _chain(layout).write_bytes(b"".join(r.model_dump_json().encode() + b"\n" for r in rewritten))
    assert open_reader(layout).verify_chain().ok  # not encrypted: the walk alone finds nothing
    check = check_chain(layout, (scan.id,))
    assert (check.ok, check.reason) == (False, RECORDED_ENTRY_MISSING)
    attestation = build_attestation(layout, scan.id, SETTINGS)
    assert (attestation.chain_status, attestation.chain_guarantee) == ("broken", None)


def test_the_attestation_says_what_a_verified_chain_was_checked_against(
    layout: StateLayout,
) -> None:
    scan = _stored(layout, sent=1)
    attestation = build_attestation(layout, scan.id, SETTINGS)
    assert attestation.chain_seal == "none"
    assert "no keyed check" in (attestation.chain_guarantee or "")
    assert attestation.chain_guarantee is not None
    assert attestation.chain_guarantee in attestation.attestation_text
    assert attestation.to_api()["chain_guarantee"] == attestation.chain_guarantee


@pytest.mark.parametrize("encrypted", [True, False])
def test_a_changed_payload_breaks_the_attestation_and_leaves_no_term_check(
    layout: StateLayout, monkeypatch: pytest.MonkeyPatch, encrypted: bool
) -> None:
    monkeypatch.setenv("LEDGER_PASS", "synthetic passphrase for tests only")
    settings = Settings.model_validate(
        {
            "privacy": {
                "domain_terms": ["QuokkaPay"],
                "vault": {"key_source": "passphrase", "passphrase": "env:LEDGER_PASS"},
            }
        }
    )
    scan = _stored(layout, sent=3, encrypted=settings if encrypted else None)
    before = build_attestation(layout, scan.id, settings)
    assert before.chain_status == "verified" and before.zero_leak.terms_checked
    digest = sorted(sha256_hex(_text(index)) for index in range(3))[-1]
    body = layout.root / "ledger" / "payloads" / digest[:2] / digest
    body.write_bytes(body.read_bytes()[:-1] + b"\xff")
    check = check_chain(layout, (scan.id,), settings)
    assert (check.ok, check.reason, check.guarantee) == (False, PAYLOAD_CHANGED, None)
    made = build_attestation(layout, scan.id, settings)
    assert made.chain_status == "broken" and "a stored payload was changed" in made.attestation_text
    assert "3 sanitised payload(s)" in made.attestation_text
    assert "not checked (a stored payload could not be read)" in made.attestation_text
    assert "0 occurrences" not in made.attestation_text and not made.zero_leak.terms_checked
    assert made.privacy_score is not None and made.privacy_score <= 50
    # The other scans of the project keep their own verdict.
    assert check_chain(layout, (new_scan_id(),), settings).ok
