"""A finding names the request that produced its verdict: task, prompt and ledger entry (E23-02).

The signed manifest and the report are audit evidence, so these are scans with the shipped stages
and a scripted model, and the checks compare the finding with what the ledger recorded.
"""

import socket
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codekavach.core.models.enums import EgressOutcome
from codekavach.llm.tasks import build_task
from codekavach.privacy.egress.transport import Transport
from codekavach.report.model.build import build_report_document
from codekavach.report.render.manifest import build_manifest
from tests.support.context_scan import (
    ScriptedProvider,
    called,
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


def combined(prompt: str) -> dict[str, Any]:
    return {
        **verdict(True, confidence="high"),
        "severity": "high",
        "impact": "Another customer's rows are read.",
        "exploit_scenario": "",
        "remediation": "Bind the value as a parameter.",
        "secure_example": "",
        "secure_example_language": "",
    }


def test_combined_mode_records_the_review_task_in_the_finding_and_the_manifest(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    overrides = settings_overrides()
    overrides["llm"] = {"review_mode": "combined"}
    provider = ScriptedProvider(script=[combined])
    done = scan_with(monkeypatch, root, provider, overrides)
    (review,) = done.finding().provenance.llm_reviews
    task = build_task("review", few_shot_limit=done.settings.llm.few_shot_examples)
    assert (review.task, review.prompt_version, review.prompt_hash) == (
        "review",
        task.prompt_version,
        task.prompt_hash,
    )
    document = build_report_document(done.outcome.scan, [done.finding()], done.settings, None)
    recorded = build_manifest([], document).prompt_template_hashes
    assert recorded == ((f"review/{task.prompt_version}", task.prompt_hash),)


def test_separate_mode_points_at_the_triage_entry_not_at_the_last_one(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    overrides = settings_overrides()
    overrides["llm"] = {"review_mode": "separate", "tasks": ["triage", "explain", "remediate"]}
    provider = ScriptedProvider(script=[lambda _: verdict(True, confidence="high")])
    done = scan_with(monkeypatch, root, provider, overrides)
    sent = done.ledger(SENT)
    assert [record.task for record in sent] == ["triage", "explain", "remediate"]
    (review,) = done.finding().provenance.llm_reviews
    assert review.task == "triage" and review.ledger_seq == sent[0].seq


class RemoteScriptedProvider(ScriptedProvider):
    """The scripted model behind the (replaced) transport, so the response cache applies."""

    respond = None  # type: ignore[assignment]

    def send(self, request: Any, _ticket: Any, **_: Any) -> Any:
        raw = ScriptedProvider.respond(self, request)
        return SimpleNamespace(status=raw.status, body=raw.body, headers={})


def test_a_second_scan_answered_from_the_cache_keeps_its_review(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    overrides = settings_overrides()
    overrides["privacy"]["pseudonym"] = {"link_mode": "per_engagement"}
    script = [
        lambda p: verdict(None, ask=[("callee_body", called(p)[0])]),
        lambda _: verdict(False, confidence="high"),
    ]
    provider = RemoteScriptedProvider(script=script)
    monkeypatch.setattr(Transport, "send", provider.send)
    first = scan_with(monkeypatch, root, provider, overrides)
    assert len(first.ledger(SENT)) == len(provider.prompts) == 2
    assert not first.finding().provenance.llm_reviews[0].from_cache

    second = scan_with(monkeypatch, root, provider, overrides)
    assert len(provider.prompts) == 2 and second.ledger(SENT) == []
    (review,) = second.finding().provenance.llm_reviews
    assert review.from_cache and review.ledger_seq is None
    assert review.is_vulnerable is False and review.context_rounds == 1
