"""What ``[gate]`` asks of the egress ledger, on a real ledger (ADR-0047)."""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.egress import TokenCounts
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.scan import Scan
from codekavach.core.models.summary import EgressTotals
from codekavach.core.models.text import SanitisedText
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.ledger import EgressDraft, open_reader, open_writer
from codekavach.risk.egress_gate import failed_checks
from tests.support.factories import FIXED_NOW, make_scan

ON_SITE = {
    "llm": {
        "local_provider": "ours",
        "providers": {
            "ours": {
                "kind": "openai-compatible",
                "model": "m",
                "base_url": "http://localhost:8080/v1",
            },
            "hosted": {"kind": "anthropic", "model": "m"},
        },
    }
}
SENT, BLOCKED = EgressOutcome.SENT, EgressOutcome.BLOCKED
L2, L3 = PrivacyLevel.L2, PrivacyLevel.L3


@pytest.fixture
def layout(tmp_path: Path) -> StateLayout:
    return StateLayout(tmp_path / ".codekavach")


def stored(layout: StateLayout, *entries: tuple[str, PrivacyLevel, EgressOutcome]) -> Scan:
    """A finished scan with these ledger entries."""
    scan = make_scan()
    writer = open_writer(layout.root, encrypt_at_rest=False)
    for index, (provider, level, outcome) in enumerate(entries):
        text = f"def fn_{index}(param_1):\n    return param_1\n"
        writer.append(
            EgressDraft(
                timestamp=FIXED_NOW + timedelta(seconds=index),
                scan_id=scan.id,
                candidate_id=None,
                provider=provider,
                model="m-1",
                task="triage",
                level=level,
                payload_hash=sha256_hex(text),
                token_counts=TokenCounts(prompt=10),
                outcome=outcome,
                block_code="guard_secret_detected" if outcome is BLOCKED else None,
            ),
            SanitisedText(text),
        )
    assert scan.summary is not None
    totals = EgressTotals.from_records(open_reader(layout).records(scan.id))
    scan = scan.evolve(summary=scan.summary.evolve(egress=totals))
    OnDiskArtefactStore(layout, scan.id).put(keys.SCAN_RECORD, scan)
    return scan


def codes(layout: StateLayout, scan: Scan, asked: int = 0, **gate: Any) -> list[str]:
    settings = Settings.model_validate({**ON_SITE, "gate": gate})
    return [item.code for item in failed_checks(settings, layout.root, str(scan.id), asked=asked)]


def test_nothing_is_asked_by_default(layout: StateLayout) -> None:
    scan = stored(layout, ("mock", L2, BLOCKED))
    assert codes(layout, scan) == []


def test_a_blocked_payload_fails_only_when_that_is_asked(layout: StateLayout) -> None:
    scan = stored(layout, ("mock", L3, SENT), ("mock", L3, BLOCKED))
    assert codes(layout, scan, fail_on_blocked_payloads=True) == ["payloads_blocked"]
    assert codes(layout, scan, fail_on_ledger=True) == []


def test_a_payload_below_the_required_level_fails(layout: StateLayout) -> None:
    scan = stored(layout, ("hosted", L2, SENT), ("hosted", L3, SENT))
    assert codes(layout, scan, require_level="L3") == ["level_below_required"]
    assert codes(layout, scan, require_level="L2") == []


def test_a_payload_that_was_blocked_was_not_sent_below_the_level(layout: StateLayout) -> None:
    assert codes(layout, stored(layout, ("hosted", L2, BLOCKED)), require_level="L3") == []


def test_the_clients_own_model_may_see_more(layout: StateLayout) -> None:
    assert codes(layout, stored(layout, ("ours", L2, SENT)), require_level="L3") == []


@pytest.mark.parametrize(
    "gate", [{"fail_on_ledger": True}, {"fail_on_blocked_payloads": True}, {"require_level": "L1"}]
)
@pytest.mark.parametrize("damage", ["deleted", "cut", "altered"])
def test_a_ledger_that_is_not_whole_fails_every_condition(
    layout: StateLayout, gate: dict[str, Any], damage: str
) -> None:
    scan = stored(layout, ("mock", L3, SENT), ("mock", L3, SENT))
    assert codes(layout, scan, **gate) == []
    chain = layout.root / "ledger" / "chain.ndjson"
    lines = chain.read_bytes().splitlines(keepends=True)
    if damage == "deleted":
        chain.unlink()
    elif damage == "cut":
        chain.write_bytes(lines[0])
    else:
        chain.write_bytes(b"".join(lines).replace(b"m-1", b"m-2"))
    assert codes(layout, scan, **gate)[0] in {"ledger_broken", "ledger_unreadable"}


def test_a_ledger_that_knows_fewer_requests_than_the_review_fails(layout: StateLayout) -> None:
    scan = stored(layout, ("mock", L3, SENT))
    assert codes(layout, scan, asked=1, fail_on_ledger=True) == []
    assert codes(layout, scan, asked=2, fail_on_ledger=True) == ["ledger_incomplete"]
