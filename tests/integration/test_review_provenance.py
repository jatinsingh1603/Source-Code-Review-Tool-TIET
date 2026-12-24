"""A finding names the request that produced its verdict: task, prompt and ledger entry (E23-02).

The signed manifest and the report are audit evidence, so these are scans with the shipped stages
and a scripted model, and the checks compare the finding with what the ledger recorded.
"""

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models.enums import EgressOutcome
from codekavach.core.notices import ANSWERS_REUSED
from codekavach.core.store.admin import ANSWERS_DIR
from codekavach.core.store.usage import read_notices, reused_answers
from codekavach.llm.cache import CachedResponse, CacheKey, ResponseCache
from codekavach.llm.tasks import build_task
from codekavach.privacy.egress.transport import Transport
from codekavach.report.model.build import build_report_document, summarise_ledger
from codekavach.report.render.manifest import build_manifest
from tests.support.context_scan import (
    RemoteScriptedProvider,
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


def test_a_second_scan_answered_from_the_cache_keeps_its_review(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    overrides = settings_overrides()
    overrides["llm"]["verify"] = "auto"
    overrides["privacy"]["pseudonym"] = {"link_mode": "per_engagement"}
    script = [
        lambda p: verdict(None, ask=[("callee_body", called(p)[0])]),
        lambda _: verdict(False, confidence="high", cited=[1]),
        lambda _: verdict(False, confidence="high", cited=[1]),  # the second look agrees
    ]
    provider = RemoteScriptedProvider(script=script)
    monkeypatch.setattr(Transport, "send", provider.send)
    first = scan_with(monkeypatch, root, provider, overrides)
    assert len(first.ledger(SENT)) == len(provider.prompts) == 3
    assert not first.finding().provenance.llm_reviews[0].from_cache

    second = scan_with(monkeypatch, root, provider, overrides)
    assert len(provider.prompts) == 3 and second.ledger(SENT) == []
    (review,) = second.finding().provenance.llm_reviews
    assert review.from_cache and review.ledger_seq is None
    assert review.is_vulnerable is False and review.context_rounds == 1
    assert review.consensus is not None and review.consensus.second_look == "agreed"
    assert all(vote.from_cache and vote.ledger_seq is None for vote in review.consensus.votes)
    # said to the reader, in the notices and in the privacy section, and unreadable on disk
    state = second.outcome.state_dir
    core_id = str(second.outcome.scan.id)
    assert reused_answers(state, core_id) == 3
    assert ANSWERS_REUSED in [notice.code for notice in read_notices(state, core_id)]
    assert ANSWERS_REUSED not in [
        notice.code for notice in read_notices(state, str(first.outcome.scan.id))
    ]
    ledger = summarise_ledger(state, core_id, second.settings)
    assert (ANSWERS_REUSED, "3") in ledger.disclosure
    stored = [path for path in (state / ANSWERS_DIR).rglob("*") if path.is_file()]
    assert len(stored) == 3
    assert not any(b"is_vulnerable" in path.read_bytes() for path in stored)


@pytest.mark.privacy
def test_another_salt_is_never_answered_from_the_cache(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    overrides = settings_overrides()
    overrides["llm"]["verify"] = "off"
    provider = RemoteScriptedProvider(script=[lambda _: verdict(True, confidence="high")])
    monkeypatch.setattr(Transport, "send", provider.send)
    scopes: list[str] = []
    original = ResponseCache.get

    def get(self: ResponseCache, key: CacheKey) -> CachedResponse | None:
        scopes.append(key.scope)
        return original(self, key)

    monkeypatch.setattr(ResponseCache, "get", get)
    for salt in ("5a" * 32, "5b" * 32):  # as every new scan draws one (per_scan, the default)
        done = scan_with(monkeypatch, root, provider, overrides, salt=salt)
        assert done.ledger(SENT)
    assert len(set(scopes)) == 2
    assert all(scopes)
