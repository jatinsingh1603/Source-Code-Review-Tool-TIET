"""Nothing from a benchmark's ground truth reaches a payload, at any level (#279).

``docs/eval/DATA_HYGIENE.md`` states the rule. The test runs the evaluation's own scan on each
layout and walks every payload it prepared, sent or not.
"""

import re
from pathlib import Path

import pytest

from codekavach.eval.datasets.layouts import Dataset, load_dataset, resolve_dataset
from codekavach.eval.scanrun import scan_dataset
from tests.support.benchmarks import BUILDERS

pytestmark = pytest.mark.security
CASE_ID = re.compile(
    r"(?i)benchmarktest\d+|cwe\d+_\w+|\b(?:sqli|cmdi)-\d+|potential flaw|\bgoodG2B|\bbad(?:Sink)?\("
)


def leaked(dataset: Dataset, text: str) -> list[str]:
    """The item ids, answer-file lines and case ids of ``dataset`` found in ``text``."""
    wanted = {item.id for item in dataset.truth}
    for name in dataset.truth_files:
        path = dataset.root / name
        if path.suffix in {".csv", ".xml"} and path.is_file():
            wanted |= {line.strip() for line in path.read_text().splitlines() if line.strip()}
    return [value for value in sorted(wanted) if value in text] + CASE_ID.findall(text)


@pytest.mark.parametrize("level", ["L1", "L3", "L4"])
@pytest.mark.parametrize("layout", list(BUILDERS))
def test_no_payload_of_a_benchmark_states_the_answer(
    layout: str, level: str, tmp_path: Path
) -> None:
    dataset = load_dataset(BUILDERS[layout](tmp_path / "data"))
    art = scan_dataset(dataset, level=level)
    assert art.payloads, "the layout must produce payloads or the test proves nothing"
    for payload in art.payloads:
        assert leaked(dataset, payload.text) == []


def test_no_payload_of_the_bundled_dataset_states_the_answer() -> None:
    dataset = resolve_dataset("kavachbank")
    art = scan_dataset(dataset, level="L1")
    assert art.payloads
    for payload in art.payloads:
        assert leaked(dataset, payload.text) == []


def test_the_walk_finds_a_planted_answer(tmp_path: Path) -> None:
    dataset = load_dataset(BUILDERS["owasp"](tmp_path / "data"))
    assert leaked(dataset, "BenchmarkTest00001, sqli, true, 89")
    assert leaked(load_dataset(BUILDERS["juliet"](tmp_path / "ju")), "/* POTENTIAL FLAW */")
