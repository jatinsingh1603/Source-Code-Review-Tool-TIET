"""The sealed head of the egress ledger finds what the keyless chain cannot (E12).

Entries cut off the end, a deleted chain, a chain rewritten with fresh hashes and a stripped seal
are all consistent chains. Each is found here with the ledger's key, and without it as far as the
unauthenticated head goes. A ledger written by an earlier release still opens, verifies and grows,
and says that its older entries have the weaker guarantee.
"""

import json
import secrets
from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import SecretStr

from codekavach.cli.ledger import StepResult, VerifyContext, chain_step, payloads_step
from codekavach.config import Settings
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.egress import EgressRecord, TokenCounts
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.text import SanitisedText
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.chain import RECORDED_ENTRY_MISSING, check_chain
from codekavach.privacy.egress.ledger import (
    ChainReport,
    EgressDraft,
    LedgerIntegrityError,
    LedgerReader,
    LedgerWriter,
    open_reader,
    open_writer,
)
from codekavach.privacy.egress.seal import SealedHead, guarantee
from codekavach.privacy.vault.crypto import RecordCipher, new_data_key, wrap_data_key
from tests.support.factories import FIXED_NOW, SCAN_ID

pytestmark = pytest.mark.privacy

KEY = SecretStr("5a" * 32)


def text_of(index: int) -> str:
    return f"def fn_{index}(param_{index}):\n    return param_{index}\n"


def draft(index: int, model: str = "mock-1") -> EgressDraft:
    return EgressDraft(
        timestamp=FIXED_NOW + timedelta(seconds=index),
        scan_id=SCAN_ID,
        candidate_id=None,
        provider="mock",
        model=model,
        task="triage",
        level=PrivacyLevel.L3,
        payload_hash=sha256_hex(text_of(index)),
        token_counts=TokenCounts(prompt=10),
        outcome=EgressOutcome.SENT,
    )


def add(writer: LedgerWriter, *indexes: int) -> None:
    for index in indexes:
        writer.append(draft(index), SanitisedText(text_of(index)))


@pytest.fixture
def state(tmp_path: Path) -> Path:
    directory = tmp_path / "state"
    add(open_writer(directory, key=KEY), 1, 2, 3, 4)
    return directory


def chain_of(state: Path) -> Path:
    return state / "ledger" / "chain.ndjson"


def head_of(state: Path) -> Path:
    return state / "ledger" / "head.json"


def header_of(state: Path) -> Path:
    return state / "ledger" / "header.json"


def lines_of(state: Path) -> list[bytes]:
    return chain_of(state).read_bytes().splitlines(keepends=True)


def verify(state: Path, key: SecretStr | None = KEY) -> ChainReport:
    return open_reader(state, key=key).verify_chain()


def resealed(state: Path, model: str = "another-model") -> list[EgressRecord]:
    """The same chain with every entry changed and every hash computed again."""
    chain: list[EgressRecord] = []
    for index in range(1, len(lines_of(state)) + 1):
        d = draft(index, model)
        chain.append(
            EgressRecord.seal(
                prev=chain[-1] if chain else None,
                timestamp=d.timestamp,
                scan_id=SCAN_ID,
                candidate_id=None,
                provider=d.provider,
                model=d.model,
                task=d.task,
                level=d.level,
                payload_hash=d.payload_hash,
                token_counts=d.token_counts,
                outcome=d.outcome,
            )
        )
    return chain


def write(state: Path, chain: list[EgressRecord]) -> None:
    chain_of(state).write_bytes(b"".join(r.model_dump_json().encode() + b"\n" for r in chain))


def strip_seal(state: Path) -> None:
    header = json.loads(header_of(state).read_bytes())
    header_of(state).write_text(json.dumps({**header, "format_version": 1}))
    head_of(state).unlink()


def test_an_intact_ledger_is_checked_with_its_key(state: Path) -> None:
    report = verify(state)
    assert report == ChainReport(True, 4, None, None, "keyed", 1, 0)
    assert guarantee(report.seal, report.keyed_from) == "checked with the ledger's key"


def test_without_the_key_the_report_says_that_the_keyed_check_did_not_run(state: Path) -> None:
    report = verify(state, key=None)
    assert report.ok and report.seal == "not_run"
    assert "keyed check not run" in guarantee(report.seal, report.keyed_from)


@pytest.mark.parametrize("key", [KEY, None])
def test_entries_cut_off_the_end_are_found(state: Path, key: SecretStr | None) -> None:
    chain_of(state).write_bytes(b"".join(lines_of(state)[:2]))
    report = verify(state, key)
    assert (report.ok, report.reason, report.first_bad_seq) == (False, "entries_cut", 3)


def test_a_deleted_chain_is_found(state: Path) -> None:
    chain_of(state).unlink()
    report = verify(state)
    assert (report.ok, report.reason, report.first_bad_seq) == (False, "entries_cut", 1)


@pytest.mark.parametrize("key", [KEY, None])
def test_a_chain_rewritten_with_fresh_hashes_is_found(state: Path, key: SecretStr | None) -> None:
    write(state, resealed(state))
    report = verify(state, key)
    assert (report.ok, report.reason, report.first_bad_seq) == (False, "seal_mismatch", 4)


def test_a_head_made_up_for_a_rewritten_chain_is_found_with_the_key(state: Path) -> None:
    chain = resealed(state)
    write(state, chain)
    ledger_id = json.loads(header_of(state).read_bytes())["ledger_id"]
    forged = SealedHead.seal(
        secrets.token_bytes(32), ledger_id, seq=4, entry_hash=chain[-1].entry_hash, keyed_from=1
    )
    head_of(state).write_bytes(forged.to_json())
    assert verify(state).reason == "seal_invalid"
    assert verify(state, key=None).seal == "not_run"  # never presented as a keyed check


@pytest.mark.parametrize(
    "content", [b"", b"not json", b"[]", b'{"format_version": 1}', b"x" * 5000]
)
def test_a_damaged_head_is_found(state: Path, content: bytes) -> None:
    head_of(state).write_bytes(content)
    assert verify(state).reason == "seal_invalid"


def test_a_missing_head_is_found(state: Path) -> None:
    head_of(state).unlink()
    assert (verify(state).ok, verify(state).reason) == (False, "seal_missing")


def test_a_ledger_dressed_up_as_an_older_one_is_found(state: Path) -> None:
    write(state, resealed(state))
    strip_seal(state)
    assert (verify(state).ok, verify(state).reason) == (False, "seal_removed")
    assert verify(state, key=None).seal == "none"  # the weaker guarantee, and labelled as such


def test_entries_added_without_the_key_are_found(state: Path) -> None:
    chain = [EgressRecord.model_validate_json(line) for line in lines_of(state)]
    for index in (5, 6):
        d = draft(index)
        chain.append(
            EgressRecord.seal(
                prev=chain[-1], timestamp=d.timestamp, scan_id=SCAN_ID, candidate_id=None,
                provider=d.provider, model=d.model, task=d.task, level=d.level,
                payload_hash=d.payload_hash, token_counts=d.token_counts, outcome=d.outcome,
            )
        )  # fmt: skip
    write(state, chain)
    assert (verify(state).reason, verify(state).first_bad_seq) == ("unsealed_entries", 5)
    with pytest.raises(LedgerIntegrityError, match="added without the ledger's key"):
        add(open_writer(state, key=KEY), 7)


@pytest.mark.parametrize("damage", ["cut", "deleted", "rewritten", "head"])
def test_nothing_is_appended_to_a_ledger_that_does_not_fit_its_seal(
    state: Path, damage: str
) -> None:
    if damage == "cut":
        chain_of(state).write_bytes(b"".join(lines_of(state)[:3]))
    elif damage == "deleted":
        chain_of(state).unlink()
    elif damage == "rewritten":
        write(state, resealed(state))
    else:
        head_of(state).unlink()
    before = chain_of(state).read_bytes() if chain_of(state).exists() else None
    with pytest.raises(LedgerIntegrityError, match="not appending"):
        add(open_writer(state, key=KEY), 9)
    assert (chain_of(state).read_bytes() if chain_of(state).exists() else None) == before


def test_an_append_interrupted_before_the_seal_is_accepted_and_said(state: Path) -> None:
    older = head_of(state).read_bytes()
    writer = open_writer(state, key=KEY)
    add(writer, 5)
    head_of(state).write_bytes(older)  # as if the machine stopped between the two writes
    report = verify(state)
    assert report.ok and report.unsealed == 1
    assert "not sealed yet" in guarantee(report.seal, report.keyed_from, report.unsealed)
    step = chain_step(VerifyContext(open_reader(state, key=KEY)))
    assert step.ok and [code for code, _text in step.warnings] == ["ledger_tail_unsealed"]
    add(writer, 6)
    assert verify(state) == ChainReport(True, 6, None, None, "keyed", 1, 0)


def old_ledger(state: Path, entries: int = 3) -> None:
    """A ledger as releases before the sealed head wrote it."""
    ledger = StateLayout(state).ensure().root / "ledger"
    ledger.mkdir()
    data_key, ledger_id = new_data_key(), "00112233445566ff"
    wrapped = wrap_data_key(bytes.fromhex(KEY.get_secret_value()), data_key)
    header = {
        "format_version": 1, "ledger_id": ledger_id, "encrypted": True, "key_source": "caller",
        "kdf": None, "wrapped_data_key": wrapped.hex(),
    }  # fmt: skip
    (ledger / "header.json").write_text(json.dumps(header))
    chain_of(state).write_bytes(b"\n" * entries)
    write(state, resealed(state, model="mock-1"))
    cipher = RecordCipher(data_key)
    for index in range(1, entries + 1):
        digest, nonce = sha256_hex(text_of(index)), secrets.token_bytes(12)
        body = ledger / "payloads" / digest[:2] / digest
        body.parent.mkdir(parents=True, exist_ok=True)
        aad = b"ck-ledger-payload-v1\x00" + ledger_id.encode()
        body.write_bytes(nonce + cipher.seal(nonce, aad, text_of(index).encode()))


def test_a_ledger_of_an_earlier_release_opens_and_verifies_with_the_weaker_guarantee(
    tmp_path: Path,
) -> None:
    state = tmp_path / "old"
    old_ledger(state)
    before = {p: p.read_bytes() for p in state.rglob("*") if p.is_file()}
    report = verify(state)
    assert report == ChainReport(True, 3, None, None, "none", None, 0)
    assert "earlier release" in guarantee(report.seal, report.keyed_from)
    reader = open_reader(state, key=KEY)
    assert reader.payload_text(sha256_hex(text_of(2))) == SanitisedText(text_of(2))
    assert reader.verify_payloads().ok
    assert {p: p.read_bytes() for p in before} == before  # reading upgrades nothing


def test_an_older_ledger_is_sealed_by_its_next_append(tmp_path: Path) -> None:
    state = tmp_path / "old"
    old_ledger(state)
    add(open_writer(state, key=KEY), 4, 5)
    report = verify(state)
    assert report == ChainReport(True, 5, None, None, "keyed", 4, 0)
    words = guarantee(report.seal, report.keyed_from)
    assert "from entry 4 on" in words and "earlier release" in words
    reader = open_reader(state, key=KEY)
    assert reader.verify_payloads().ok and reader.verify_payloads().checked == 5
    strip_seal(state)
    assert verify(state).reason == "seal_removed"


def test_an_older_ledger_with_a_broken_chain_is_not_sealed_as_if_it_were_intact(
    tmp_path: Path,
) -> None:
    state = tmp_path / "old"
    old_ledger(state)
    lines = lines_of(state)
    chain_of(state).write_bytes(lines[0] + lines[2])
    with pytest.raises(LedgerIntegrityError, match="seq_gap"):
        add(open_writer(state, key=KEY), 4)
    assert not head_of(state).exists()


def test_two_writers_that_meet_an_older_ledger_leave_one_seal(tmp_path: Path) -> None:
    state = tmp_path / "old"
    old_ledger(state)
    first, second = open_writer(state, key=KEY), open_writer(state, key=KEY)
    add(first, 4)
    add(second, 5)
    add(first, 6)
    assert verify(state) == ChainReport(True, 6, None, None, "keyed", 4, 0)


def test_a_ledger_that_is_not_encrypted_has_no_seal_and_says_so(tmp_path: Path) -> None:
    state = tmp_path / "plain"
    add(open_writer(state, encrypt_at_rest=False), 1, 2)
    assert not head_of(state).exists()
    report = open_reader(state).verify_chain()
    assert report.ok and report.seal == "none"


def test_a_scan_that_appends_during_the_walk_is_not_taken_for_tampering(
    state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer = open_writer(state, key=KEY)
    reader = open_reader(state, key=KEY)
    walk, pending = LedgerReader._walk, [5, 6]

    def busy(self: LedgerReader, sealed_seq: int) -> tuple[ChainReport, str]:
        if self is reader and pending:
            add(writer, *pending)
            pending.clear()
        return walk(self, sealed_seq)

    monkeypatch.setattr(LedgerReader, "_walk", busy)
    assert reader.verify_chain() == ChainReport(True, 6, None, None, "keyed", 1, 0)


def test_an_entry_hash_kept_elsewhere_must_still_be_there(state: Path) -> None:
    layout, settings = StateLayout(state), Settings()
    reader = open_reader(state, key=KEY)
    head = [record.entry_hash for record in reader.records()][-1]
    assert check_chain(layout, (), settings, reader=reader, recorded_head=head).ok
    check = check_chain(layout, (), settings, reader=reader, recorded_head="0" * 64)
    assert (check.ok, check.reason, check.guarantee) == (False, RECORDED_ENTRY_MISSING, None)


def test_the_command_reports_the_seal_and_the_guarantee(state: Path) -> None:
    step = chain_step(VerifyContext(open_reader(state, key=KEY)))
    assert step.ok and step.data["seal"] == "keyed"
    assert step.summary == "chain intact: 4 records; checked with the ledger's key"
    chain_of(state).write_bytes(b"".join(lines_of(state)[:2]))
    step = chain_step(VerifyContext(open_reader(state, key=KEY)))
    assert not step.ok and step.error_code == "ledger_chain_broken"
    assert "removed from the end" in step.message


def payloads_of(state: Path, key: SecretStr | None = KEY) -> StepResult:
    context = VerifyContext(open_reader(state, key=key))
    assert chain_step(context).ok
    return payloads_step(context)


def test_a_stored_payload_that_was_changed_fails_the_check(state: Path) -> None:
    digest = sha256_hex(text_of(2))
    body = state / "ledger" / "payloads" / digest[:2] / digest
    sealed = body.read_bytes()
    assert payloads_of(state).ok
    for changed in (sealed[:-1] + bytes([sealed[-1] ^ 1]), b"short", text_of(2).encode()):
        body.write_bytes(changed)
        step = payloads_of(state)
        assert (step.ok, step.error_code) == (False, "ledger_payload_mismatch")
        assert step.data["mismatched"] == [digest]
    # Without the key nothing tells a changed body from an intact one: said, and not a failure.
    without = payloads_of(state, None)
    assert without.ok and len(without.data["unreadable"]) == 4
