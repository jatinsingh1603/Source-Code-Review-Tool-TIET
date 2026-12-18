"""``tests/privacy/README.md`` and the modules of the privacy tier stay in step (E28-01, #256)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TIER = ROOT / "tests" / "privacy"
_MODULE = re.compile(r"`(test_[a-z0-9_]+\.py)`")
_INVARIANT_ROW = re.compile(r"^\| (I[1-6]) \|", re.MULTILINE)


def _rows() -> list[str]:
    return [line for line in (TIER / "README.md").read_text().splitlines() if line.startswith("| ")]


def test_every_module_is_in_exactly_one_row_and_every_row_names_a_module() -> None:
    named: list[str] = []
    for row in _rows():
        modules = _MODULE.findall(row)
        if row.startswith(("| Invariant", "| Control", "|---")):
            continue
        assert modules, f"a row names no module: {row}"
        named.extend(modules)
    present = sorted(p.name for p in TIER.glob("test_*.py"))
    assert sorted(set(named)) == present, "README rows and modules differ"
    assert len(named) == len(set(named)), "a module is listed twice"


def test_every_invariant_has_a_row() -> None:
    found = _INVARIANT_ROW.findall((TIER / "README.md").read_text())
    assert found == ["I1", "I2", "I3", "I4", "I5", "I6"]
