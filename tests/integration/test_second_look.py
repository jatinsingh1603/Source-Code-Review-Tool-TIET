"""The second look at a dismissal in a whole scan: guarded, ledgered, budgeted, never a removal."""

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models.enums import EgressOutcome
from codekavach.llm.tasks.templated import CHALLENGES
from codekavach.privacy.egress.transport import Transport
from tests.support.context_scan import (
    RemoteScriptedProvider,
    ScriptedProvider,
    line_with,
    scan_with,
    settings_overrides,
    verdict,
    write_project,
)

SENT = EgressOutcome.SENT


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return write_project(tmp_path)


def overrides(**llm: Any) -> dict[str, Any]:
    chosen = settings_overrides()
    chosen["llm"] = {"tasks": ["triage"], "verify": "auto", **llm}
    return chosen


def dismiss(prompt: str) -> dict[str, Any]:
    return verdict(False, confidence="high", cited=[line_with(prompt, "execute")])


def test_a_wrong_dismissal_of_a_real_injection_ends_as_undecided(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    confirm = verdict(True, confidence="high", reasoning="The digits check is never made here.")
    provider = ScriptedProvider(script=[dismiss, lambda _: confirm])
    done = scan_with(monkeypatch, root, provider, overrides())
    sent = done.ledger(SENT)
    assert len(sent) == len(provider.prompts) == 2
    assert sent[0].payload_hash == sent[1].payload_hash  # nothing further was disclosed
    assert len(done.ledger(EgressOutcome.COMPLETED)) == 2 and done.reader.verify_chain().ok
    assert CHALLENGES["dismissal"].strip() in provider.prompts[1]
    finding = done.finding()
    (review,) = finding.provenance.llm_reviews
    assert review.is_vulnerable is None and "digits check" in review.reasoning
    assert review.ledger_seq == sent[1].seq
    assert review.consensus is not None and review.consensus.second_look == "disagreed"
    assert [vote.ledger_seq for vote in review.consensus.votes] == [each.seq for each in sent]


def test_a_supported_dismissal_stands_and_the_finding_is_still_reported(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    done = scan_with(monkeypatch, root, ScriptedProvider(script=[dismiss]), overrides())
    (review,) = done.finding().provenance.llm_reviews
    assert review.is_vulnerable is False
    assert review.consensus is not None and review.consensus.second_look == "agreed"
    assert done.finding().status.value == "open"


def test_the_budget_bounds_the_second_look(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    provider = RemoteScriptedProvider(script=[dismiss])
    monkeypatch.setattr(Transport, "send", provider.send)
    done = scan_with(monkeypatch, root, provider, overrides(budget={"max_requests": 1}))
    assert len(done.ledger(SENT)) == 1
    (review,) = done.finding().provenance.llm_reviews
    assert review.is_vulnerable is False
    assert review.consensus is not None and review.consensus.second_look == "unanswered"
