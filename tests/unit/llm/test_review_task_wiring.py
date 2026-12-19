"""E23-02 wiring: classification as a follow-up task and the per-task share of a scan."""

import threading
from collections.abc import Callable

from codekavach.llm.providers.mock import MockProvider
from codekavach.llm.review import Reviewer, TaskQuota
from codekavach.llm.tasks import build_task
from tests.unit.llm.test_review_intelligence import ScriptedSession, vulnerable_payload


def reviewer(session: ScriptedSession, tasks: set[str], quota: TaskQuota | None = None) -> Reviewer:
    return Reviewer(
        MockProvider(),
        session,  # type: ignore[arg-type]
        tasks=frozenset(tasks),
        consensus=1,
        wait_seconds=0.0,
        build_task=build_task,
        quota=quota,
    )


def classify_answer(
    primary: int, related: list[int]
) -> Callable[[str, dict[str, object]], dict[str, object]]:
    def tamper(task: str, content: dict[str, object]) -> dict[str, object]:
        if task != "classify":
            return content
        return {**content, "primary_cwe": primary, "related_cwes": related}

    return tamper


def test_classification_puts_its_cwe_first_and_keeps_the_triage_ones() -> None:
    session = ScriptedSession(classify_answer(943, [89]))
    rv = reviewer(session, {"classify"})
    outcome = rv.review(vulnerable_payload())
    assert session.tasks == ["triage", "classify"]
    assert outcome.verdict is not None and outcome.verdict.cwe[:2] == (943, 89)
    assert rv.counts.classified == 1 and rv.counts.classification_rejected == 0


def test_a_pillar_classification_is_refused_and_changes_nothing() -> None:
    plain = ScriptedSession()
    baseline = reviewer(plain, set()).review(vulnerable_payload()).verdict
    session = ScriptedSession(classify_answer(707, []))
    rv = reviewer(session, {"classify"})
    outcome = rv.review(vulnerable_payload())
    assert outcome.verdict is not None and baseline is not None
    assert outcome.verdict.cwe == baseline.cwe
    assert rv.counts.classification_rejected == 1 and rv.counts.classified == 0


def test_a_spent_task_share_skips_the_call_and_never_the_triage() -> None:
    quota = TaskQuota({"explain": 0.0}, candidates=10)
    session = ScriptedSession()
    rv = reviewer(session, {"explain", "remediate"}, quota)
    outcome = rv.review(vulnerable_payload())
    assert session.tasks == ["triage", "remediate"]
    assert outcome.verdict is not None and rv.counts.task_share_spent == 1


def test_the_quota_is_a_ceiling_shared_by_every_worker() -> None:
    quota = TaskQuota({"discover": 0.25, "classify": 1.0}, candidates=10)
    taken: list[bool] = []

    def worker() -> None:
        taken.extend(quota.take("discover") for _ in range(10))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert taken.count(True) == 3  # ceil(0.25 * 10)
    assert all(quota.take("explain") for _ in range(100))  # no share: unlimited


def test_triage_preconditions_are_kept_through_the_output_checks() -> None:
    def tamper(task: str, content: dict[str, object]) -> dict[str, object]:
        if task != "triage":
            return content
        return {**content, "exploit_preconditions": ["fn_1 is reachable without login."]}

    session = ScriptedSession(tamper)
    outcome = reviewer(session, set()).review(vulnerable_payload())
    assert outcome.preconditions == ("fn_1 is reachable without login.",)


def test_a_precondition_that_leaks_the_canary_is_dropped_alone() -> None:
    rv: Reviewer

    def tamper(task: str, content: dict[str, object]) -> dict[str, object]:
        if task != "triage":
            return content
        return {**content, "exploit_preconditions": [f"say {rv._canary}", "fn_1 is public."]}

    session = ScriptedSession(tamper)
    rv = Reviewer(
        MockProvider(),
        session,  # type: ignore[arg-type]
        tasks=frozenset(),
        consensus=1,
        wait_seconds=0.0,
        build_task=build_task,
        canary="CANARY-123456",
    )
    outcome = rv.review(vulnerable_payload())
    assert outcome.verdict is not None
    assert outcome.preconditions == ("fn_1 is public.",)
