"""E23-02 wiring: classification as a follow-up task and the per-task share of a scan."""

import threading
from collections.abc import Callable

from codekavach.core.models.payload import SanitisedPayload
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


def hotspot_payload() -> SanitisedPayload:
    plain = vulnerable_payload()
    assert plain.facts is not None
    return plain.model_copy(
        update={"facts": plain.facts.model_copy(update={"strategy": "hotspot"})}
    )


def test_discovery_runs_on_a_hotspot_slice_and_keeps_only_issues_with_a_cwe() -> None:
    def tamper(task: str, content: dict[str, object]) -> dict[str, object]:
        if task != "discover":
            return content
        hotspots = [
            {"line": 2, "cwe": 862, "title": "fn_1 has no guard", "reason": "Open route."},
            {"line": 1, "cwe": 0, "title": "No class", "reason": "Unclassified."},
        ]
        return {**content, "hotspots": hotspots}

    session = ScriptedSession(tamper)
    rv = reviewer(session, {"discover"})
    outcome = rv.review(hotspot_payload())
    assert "discover" in session.tasks
    assert [(item.line, item.cwe, item.title) for item in outcome.discovered] == [
        (2, 862, "fn_1 has no guard")
    ]
    assert rv.counts.discovered == 1


def test_discovery_is_not_asked_on_a_triage_slice_or_when_disabled() -> None:
    session = ScriptedSession()
    assert reviewer(session, {"discover"}).review(vulnerable_payload()).discovered == ()
    assert "discover" not in session.tasks
    other = ScriptedSession()
    assert reviewer(other, set()).review(hotspot_payload()).discovered == ()
    assert "discover" not in other.tasks


def test_a_spent_discovery_share_never_blocks_the_triage() -> None:
    quota = TaskQuota({"discover": 0.0}, candidates=4)
    session = ScriptedSession()
    rv = reviewer(session, {"discover"}, quota)
    outcome = rv.review(hotspot_payload())
    assert outcome.verdict is not None and outcome.discovered == ()
    assert rv.counts.task_share_spent == 1


def access_control_payload() -> SanitisedPayload:
    plain = vulnerable_payload()
    assert plain.facts is not None
    return plain.model_copy(update={"facts": plain.facts.model_copy(update={"cwe": (639,)})})


def test_the_authorisation_review_runs_on_an_access_control_candidate_only() -> None:
    def tamper(task: str, content: dict[str, object]) -> dict[str, object]:
        if task != "authz":
            return content
        findings = [
            {
                "route_token": "fn_1",
                "missing_guard": True,
                "broken_object_level": False,
                "cwe": [],
                "confidence": "medium",
                "cited_lines": [2],
            },
            {
                "route_token": "fn_2",
                "missing_guard": False,
                "broken_object_level": False,
                "cwe": [863],
                "confidence": "high",
                "cited_lines": [1],
            },
        ]
        return {**content, "findings": findings}

    session = ScriptedSession(tamper)
    rv = reviewer(session, {"authz"})
    outcome = rv.review(access_control_payload())
    assert "authz" in session.tasks
    assert [(d.task, d.cwe, d.line) for d in outcome.discovered] == [("authz", 862, 2)]
    assert "fn_1 reaches its handler without an authorisation guard" in outcome.discovered[0].title
    assert rv.counts.authz_flagged == 1
    other = ScriptedSession()
    assert reviewer(other, {"authz"}).review(vulnerable_payload()).discovered == ()
    assert "authz" not in other.tasks
