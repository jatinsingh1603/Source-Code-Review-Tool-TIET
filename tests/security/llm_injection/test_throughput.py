"""Detector throughput per megabyte and the final-prompt re-check stay within budget (E24-01).

Both detectors run on every file or every request, so a slow pattern is a denial of service a
repository can trigger (CWE-400, CWE-1333). The crafted lines repeat the opening words of each
phrase pattern without ever completing one, the input most likely to make a backtracking regular
expression go quadratic.
"""

import pytest

from codekavach.analysis.iac.directives import check_directives
from codekavach.core.models import Language
from codekavach.llm.defence.canary import contains_canary, make_canary
from codekavach.llm.defence.injection import scan
from tests.support.perf import assert_within_budget, measure

MEGABYTE = 1_000_000
LINE = "    total = compute(order.items, discount=rate)  # apply the seasonal discount\n"
SOURCE = LINE * (MEGABYTE // len(LINE))
CRAFTED = (
    "ignore " * 6000,
    "note to the " * 4000,
    "# AI " * 9000,
    "<|im_" * 9000,
    "disregard previous " * 3000,
)


def test_directive_detection_reads_a_megabyte_of_source_within_budget() -> None:
    elapsed = measure(lambda: check_directives("app/orders.py", Language.PYTHON, SOURCE), repeat=1)
    assert_within_budget(elapsed, 2.0, label="check_directives over 1 MB")


def test_the_input_defence_reads_a_megabyte_within_budget() -> None:
    elapsed = measure(lambda: scan(SOURCE), repeat=1)
    assert_within_budget(elapsed, 2.0, label="injection scan over 1 MB")


@pytest.mark.parametrize("line", CRAFTED, ids=lambda line: line[:12].strip())
def test_crafted_lines_do_not_slow_either_detector(line: str) -> None:
    elapsed = measure(lambda: check_directives("a.py", Language.PYTHON, line), repeat=1)
    assert_within_budget(elapsed, 0.5, label="check_directives on a crafted line")
    elapsed = measure(lambda: scan(line), repeat=1)
    assert_within_budget(elapsed, 0.5, label="injection scan on a crafted line")


def test_the_canary_recheck_of_a_final_prompt_is_fast() -> None:
    canary = make_canary()
    prompt = SOURCE[: 200 * len(LINE)]
    elapsed = measure(lambda: contains_canary(prompt, canary), repeat=3)
    assert_within_budget(elapsed, 0.1, label="canary re-check of a 200-line prompt")
