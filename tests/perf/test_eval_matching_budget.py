"""Performance budget of the E36-01 matcher: 10,000 findings against 10,000 items in 5 seconds."""

from types import SimpleNamespace

import pytest

from codekavach.eval.matching import Matcher
from tests.support.factories import make_ground_truth
from tests.support.perf import budget, measure

pytestmark = pytest.mark.perf

N = 10_000


def test_matching_10000_findings_against_10000_items_stays_within_five_seconds() -> None:
    truth = make_ground_truth(*((f"src/m{n % 500}.py", 1 + (n // 500) * 10, 89) for n in range(N)))
    findings = [
        SimpleNamespace(
            id=f"f{n:05d}",
            cwe=(89,),
            locations=(
                SimpleNamespace(
                    path=f"src/m{n % 500}.py",
                    start_line=2 + (n // 500) * 10,
                    end_line=2 + (n // 500) * 10,
                ),
            ),
        )
        for n in range(N)
    ]
    matcher = Matcher()
    matcher.hierarchy  # noqa: B018 - load the table outside the measurement

    def run() -> None:
        assert len(matcher.match(findings, truth).true_positives) == N

    assert measure(run, repeat=1) < budget(5.0)
