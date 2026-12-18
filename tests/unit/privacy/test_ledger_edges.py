"""The egress ledger refuses damaged headers, payloads, keys and chains, and fails closed."""

import json
import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import SecretStr

from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.egress import TokenCounts
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.text import SanitisedText
from codekavach.privacy.egress import ledger as ledger_module
from codekavach.privacy.egress.ledger import (
    CHAIN_FILE,
    HEADER_FILE,
    EgressDraft,
    LedgerError,
    LedgerIntegrityError,
    LedgerKeyError,
    LedgerWriter,
    open_reader,
    open_writer,
)
from tests.support.factories import FIXED_NOW, SCAN_ID

TEXT = "def fn_1(param_1):\n    return param_1\n"


def _draft(text: str = TEXT, index: int = 0) -> EgressDraft:
    return EgressDraft(
        timestamp=FIXED_NOW + timedelta(seconds=index),
        scan_id=SCAN_ID,
        candidate_id=None,
        provider="mock",
        model="mock-1",
        task="triage",
        level=PrivacyLevel.L3,
        payload_hash=sha256_hex(text),
        token_counts=TokenCounts(prompt=len(text)),
        outcome=EgressOutcome.SENT,
    )


@pytest.fixture
def state(tmp_path: Path) -> Path:
    return tmp_path / "state"


@pytest.fixture
def writer(state: Path) -> LedgerWriter:
    return open_writer(state, key_source="ephemeral")


def _ledger_dir(state: Path) -> Path:
    return next(path.parent for path in state.rglob(HEADER_FILE))


def _header(state: Path) -> dict[str, object]:
    document: dict[str, object] = json.loads((_ledger_dir(state) / HEADER_FILE).read_bytes())
    return document


def _write_header(state: Path, document: object) -> None:
    (_ledger_dir(state) / HEADER_FILE).write_text(json.dumps(document), encoding="utf-8")


@pytest.mark.parametrize(
    "change",
    [
        {"format_version": 999},
        {"ledger_id": "NOT A LEDGER ID"},
        {"ledger_id": 7},
        {"encrypted": "yes"},
        {"key_source": 3},
        {"wrapped_data_key": "zz"},
    ],
)
def test_a_damaged_header_is_refused(
    writer: LedgerWriter, state: Path, change: dict[str, object]
) -> None:
    del writer
    _write_header(state, {**_header(state), **change})
    with pytest.raises(LedgerIntegrityError, match="header is invalid"):
        open_writer(state, key_source="ephemeral")


def test_a_header_that_is_not_json_or_an_object_is_refused(
    writer: LedgerWriter, state: Path
) -> None:
    del writer
    (_ledger_dir(state) / HEADER_FILE).write_bytes(b"{not json")
    with pytest.raises(LedgerIntegrityError, match="header is invalid"):
        open_writer(state, key_source="ephemeral")
    _write_header(state, ["a", "list"])
    with pytest.raises(LedgerIntegrityError, match="header is invalid"):
        open_writer(state, key_source="ephemeral")


def test_a_header_missing_a_key_is_refused(writer: LedgerWriter, state: Path) -> None:
    del writer
    document = _header(state)
    del document["key_source"]
    _write_header(state, document)
    with pytest.raises(LedgerIntegrityError, match="header is invalid"):
        open_writer(state, key_source="ephemeral")


def test_an_encrypted_header_without_a_wrapped_key_cannot_open_payloads(
    writer: LedgerWriter, state: Path
) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    _write_header(state, {**_header(state), "wrapped_data_key": None})
    with pytest.raises(LedgerIntegrityError, match="no wrapped data key"):
        open_reader(state).payload_text(sha256_hex(TEXT))


def test_a_caller_keyed_ledger_needs_the_key_and_refuses_a_malformed_one(state: Path) -> None:
    key = SecretStr("11" * 32)
    open_writer(state, key=key).append(_draft(), SanitisedText(TEXT))
    with pytest.raises(LedgerKeyError, match="pass key="):
        open_reader(state).payload_text(sha256_hex(TEXT))
    with pytest.raises(LedgerKeyError, match="not a valid key"):
        open_reader(state, key=SecretStr("not hex")).payload_text(sha256_hex(TEXT))
    with pytest.raises(LedgerKeyError, match="does not open"):
        open_reader(state, key=SecretStr("22" * 32)).payload_text(sha256_hex(TEXT))
    assert open_reader(state, key=key).payload_text(sha256_hex(TEXT)) == SanitisedText(TEXT)


def test_an_unknown_key_source_is_refused(state: Path) -> None:
    with pytest.raises(LedgerKeyError, match="unknown ledger key source"):
        open_writer(state, key_source="carrier-pigeon")


def test_an_unknown_key_source_in_the_header_is_refused(writer: LedgerWriter, state: Path) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    _write_header(state, {**_header(state), "key_source": "carrier-pigeon"})
    with pytest.raises(LedgerKeyError):
        open_reader(state).payload_text(sha256_hex(TEXT))


def test_the_encryption_setting_must_match_the_existing_ledger(
    writer: LedgerWriter, state: Path
) -> None:
    del writer
    with pytest.raises(LedgerError, match="encryption setting differs"):
        open_writer(state, key_source="ephemeral", encrypt_at_rest=False)


def _body(state: Path) -> Path:
    payload_hash = sha256_hex(TEXT)
    return next(path for path in state.rglob(payload_hash) if path.is_file())


def test_a_tampered_or_truncated_payload_is_refused(writer: LedgerWriter, state: Path) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    body = _body(state)
    blob = body.read_bytes()
    body.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
    with pytest.raises(LedgerIntegrityError, match="cannot be authenticated"):
        open_reader(state).payload_text(sha256_hex(TEXT))
    body.write_bytes(b"short")
    with pytest.raises(LedgerIntegrityError, match="too short"):
        open_reader(state).payload_text(sha256_hex(TEXT))


def test_a_plain_payload_that_is_not_utf8_is_refused(state: Path) -> None:
    open_writer(state, encrypt_at_rest=False).append(_draft(), SanitisedText(TEXT))
    _body(state).write_bytes(b"\xff\xfe")
    with pytest.raises(LedgerIntegrityError, match="not valid UTF-8"):
        open_reader(state).payload_text(sha256_hex(TEXT))


def test_a_payload_whose_body_is_gone_reads_as_absent(state: Path) -> None:
    writer = open_writer(state, encrypt_at_rest=False)
    writer.append(_draft(), SanitisedText(TEXT))
    _body(state).unlink()
    assert open_reader(state).payload_text(sha256_hex(TEXT)) is None
    assert writer.prune(FIXED_NOW + timedelta(days=1)) == 0


def _chain(state: Path) -> Path:
    return _ledger_dir(state) / CHAIN_FILE


def test_an_incomplete_last_line_stops_appends_and_reads(writer: LedgerWriter, state: Path) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    with _chain(state).open("ab") as handle:
        handle.write(b'{"seq": 2')
    with pytest.raises(LedgerIntegrityError, match="incomplete line"):
        writer.append(_draft("x = 1\n", 1), SanitisedText("x = 1\n"))
    with pytest.raises(LedgerIntegrityError, match="entry 2 cannot be read"):
        list(open_reader(state).records())
    report = open_reader(state).verify_chain()
    assert (report.ok, report.reason) == (False, "truncated_line")
    with pytest.raises(LedgerIntegrityError, match="not intact at seq 2"):
        open_reader(state).totals()


def test_an_unreadable_last_entry_stops_appends(writer: LedgerWriter, state: Path) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    with _chain(state).open("ab") as handle:
        handle.write(b"garbage\n")
    with pytest.raises(LedgerIntegrityError, match="last entry cannot be read"):
        writer.append(_draft("x = 1\n", 1), SanitisedText("x = 1\n"))


def test_a_long_single_entry_is_read_back_across_tail_chunks(
    writer: LedgerWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ledger_module, "TAIL_CHUNK_BYTES", 8)
    first = writer.append(_draft(), SanitisedText(TEXT))
    second = writer.append(_draft("x = 1\n", 1), SanitisedText("x = 1\n"))
    assert second.seq == first.seq + 1


@pytest.mark.parametrize(
    ("message", "reason"),
    [
        ("previous hash mismatch", "prev_hash_mismatch"),
        ("timestamp regression", "timestamp_regression"),
        ("bad genesis", "genesis_mismatch"),
        ("anything else", "link_invalid"),
    ],
)
def test_link_failures_have_a_named_reason(message: str, reason: str) -> None:
    assert ledger_module._link_reason(message) == reason


def test_an_index_that_fails_twice_is_reported_as_unavailable(
    writer: LedgerWriter, state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    reader = open_reader(state)

    def broken(_self: object) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(ledger_module._Index, "_sync_once", broken)
    with pytest.raises(LedgerError, match="index is unavailable"):
        reader.records_for_payload(sha256_hex(TEXT))


def test_an_index_that_fails_once_is_rebuilt(
    writer: LedgerWriter, state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    original = ledger_module._Index._sync_once
    calls: list[int] = []

    def flaky(self: object) -> None:
        calls.append(1)
        if len(calls) == 1:
            raise sqlite3.DatabaseError("file is not a database")
        original(self)  # type: ignore[arg-type]

    monkeypatch.setattr(ledger_module._Index, "_sync_once", flaky)
    assert len(open_reader(state).records_for_payload(sha256_hex(TEXT))) == 1
    assert len(calls) == 2


def test_a_query_error_is_reported_as_an_unavailable_index(
    writer: LedgerWriter, state: Path
) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    reader = open_reader(state)

    def bad(connection: sqlite3.Connection) -> object:
        return connection.execute("SELECT * FROM no_such_table").fetchall()

    with pytest.raises(LedgerError, match="index is unavailable"):
        reader._index.read(bad)


def test_the_index_disagreeing_with_the_chain_is_refused(writer: LedgerWriter, state: Path) -> None:
    writer.append(_draft(), SanitisedText(TEXT))
    with pytest.raises(LedgerIntegrityError, match="index disagrees"):
        open_reader(state)._read_span(0, 10, 1)


def test_a_busy_ledger_lock_times_out(
    writer: LedgerWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ledger_module, "LOCK_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(ledger_module, "LOCK_POLL_SECONDS", 0.01)
    monkeypatch.setattr(ledger_module, "_try_lock", lambda _descriptor: False)
    with pytest.raises(LedgerError, match="busy"):
        writer.append(_draft(), SanitisedText(TEXT))


def test_the_reprs_name_no_path(writer: LedgerWriter, state: Path) -> None:
    assert str(state) not in repr(writer)
    assert str(state) not in repr(open_reader(state))
