"""Model review never removes a finding: the fingerprint set is the same with and without it.

E23-02. Compares fingerprint sets, not only counts, so a substitution is caught as well as a
deletion. Verdicts of every kind are generated: confirmations, dismissals with and without a
cited line, abstentions and dropped verdicts.
"""

from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from codekavach.core.models.candidate import Candidate
from codekavach.core.models.enums import Confidence, ContextKind, FindingStatus
from codekavach.core.models.finding import Finding
from codekavach.core.models.ids import CandidateId
from codekavach.core.models.location import Location
from codekavach.core.pipeline import keys
from codekavach.core.store.memory import InMemoryArtefactStore
from codekavach.privacy.restore.models import RestoredContext, RestoredVerdict
from codekavach.risk.stage import RateStage
from tests.support.factories import SAMPLE_LINE, SAMPLE_PATH, make_candidate, make_location
from tests.support.pipeline import make_run_context

pytestmark = pytest.mark.privacy


def _candidates(count: int) -> list[Candidate]:
    return [
        make_candidate(
            id=CandidateId(f"cand_01ARYZ6S41{n:016d}"),
            fingerprint=f"ckfp1:{n:032x}",
            engine_confidence=(Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH, None)[n % 4],
        )
        for n in range(1, count + 1)
    ]


def _rate(
    root: Path, candidates: list[Candidate], verdicts: list[RestoredVerdict] | None
) -> list[Finding]:
    source = root / SAMPLE_PATH
    if not source.exists():
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text(
            "".join(f"line_{n} = {n}\n" for n in range(1, SAMPLE_LINE + 10)), encoding="utf-8"
        )
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, candidates)
    if verdicts is not None:
        store.put(keys.VERDICTS_RESTORED, verdicts)
    RateStage().run(make_run_context(store=store, project_root=root).for_stage("rate"))
    return store.get_list(keys.FINDINGS, Finding)


def _verdict(candidate: Candidate, kind: int) -> RestoredVerdict:
    cited: tuple[Location, ...] = (make_location(),) if kind % 2 else ()
    is_vulnerable = (True, False, False, None, True)[kind % 5]
    needs = (
        (RestoredContext(kind=ContextKind.CALLEE_BODY, symbol="helper", reason="why"),)
        if is_vulnerable is None
        else ()
    )
    return RestoredVerdict(
        candidate_id=candidate.id,
        verdict_dropped=kind % 7 == 6,
        is_vulnerable=is_vulnerable,
        confidence=(Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)[kind % 3],
        reasoning="It is safe because of a comment that says so.",
        cited_locations=cited,
        needs_context=needs,
    )


@settings(
    max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(st.lists(st.integers(min_value=0, max_value=34), min_size=1, max_size=8))
def test_the_fingerprint_set_is_unchanged_by_any_verdicts(tmp_path: Path, kinds: list[int]) -> None:
    candidates = _candidates(len(kinds))
    without = _rate(tmp_path, candidates, None)
    verdicts = [_verdict(c, k) for c, k in zip(candidates, kinds, strict=True)]
    with_review = _rate(tmp_path, candidates, verdicts)
    assert len(with_review) == len(without) == len(candidates)
    assert {f.fingerprint for f in with_review} == {f.fingerprint for f in without}
    assert {f.status for f in with_review} == {FindingStatus.OPEN}


def test_a_scan_where_the_model_dismisses_everything_still_reports_everything(
    tmp_path: Path,
) -> None:
    candidates = _candidates(6)
    dismissals = [_verdict(c, 1) for c in candidates]  # cited dismissals
    findings = _rate(tmp_path, candidates, dismissals)
    assert sorted(f.fingerprint for f in findings) == sorted(c.fingerprint for c in candidates)
    assert all(f.confidence is Confidence.LOW for f in findings)
