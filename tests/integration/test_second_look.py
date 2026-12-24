"""The second look at a dismissal in a whole scan: guarded, ledgered, budgeted, never a removal."""

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models.enums import EgressOutcome
from codekavach.llm.tasks.templated import CHALLENGES
from codekavach.privacy.egress.transport import Transport
from codekavach.report.model.build import build_report_document
from codekavach.report.render.markdown import build_markdown
from codekavach.server.insights import consensus, llm_runs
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


def test_three_samples_are_three_ledgered_requests_and_every_report_shows_the_split(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    script = [
        lambda _: verdict(True, confidence="high", cited=[1]),
        lambda _: verdict(False, confidence="high", cited=[1]),
        lambda _: verdict(True, confidence="medium", cited=[2]),
    ]
    provider = RemoteScriptedProvider(script=script)
    monkeypatch.setattr(Transport, "send", provider.send)
    chosen = overrides(consensus=3)
    chosen["privacy"]["pseudonym"] = {"link_mode": "per_engagement"}
    done = scan_with(monkeypatch, root, provider, chosen)
    sent = done.ledger(SENT)
    assert len(sent) == 3 and len({each.payload_hash for each in sent}) == 1
    finding = done.finding()
    votes = finding.provenance.llm_reviews[0].consensus
    assert votes is not None and votes.decision is True and votes.second_look is None
    assert [vote.ledger_seq for vote in votes.votes] == [each.seq for each in sent]
    data = finding.model_dump(mode="json")
    counted = consensus(data, llm_runs(data, []))
    assert counted is not None and (counted["samples"], counted["votes_vulnerable"]) == (3, 2)
    document = build_report_document(done.outcome.scan, [finding], done.settings, None)
    assert "2 of 3 runs: vulnerable" in build_markdown(document)
    # each answer has a cache entry of its own: a second scan asks nothing and votes the same
    again = scan_with(monkeypatch, root, provider, chosen)
    assert len(provider.prompts) == 3 and again.ledger(SENT) == []
    repeated = again.finding().provenance.llm_reviews[0].consensus
    assert repeated is not None and repeated.agreement == votes.agreement


def test_two_samples_that_disagree_leave_the_finding_undecided(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    script = [lambda _: verdict(True, confidence="high"), lambda _: verdict(False)]
    provider = ScriptedProvider(script=script)
    done = scan_with(monkeypatch, root, provider, overrides(consensus=2))
    (review,) = done.finding().provenance.llm_reviews
    assert len(provider.prompts) == 2 and review.is_vulnerable is None
    assert review.consensus is not None and review.consensus.tie
