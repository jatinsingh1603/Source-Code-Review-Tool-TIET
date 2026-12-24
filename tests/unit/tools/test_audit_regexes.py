"""The regular-expression audit (#289): static shapes, measured worst case and the allowlist."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tests.support.perf import perf_factor

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "tools/dev/audit_regexes.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("audit_regexes", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["audit_regexes"] = module
    spec.loader.exec_module(module)
    return module


audit = _load()


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        (r"(a+)+$", "nested_quantifier"),
        (r"(?:x\w|\wy)+$", "overlapping_alternation"),
        (r"\d+\d*x", "optional_overlap"),
    ],
)
def test_the_risky_shapes_are_flagged(pattern: str, reason: str) -> None:
    assert reason in audit.static_risk(pattern).reasons


@pytest.mark.parametrize("pattern", [r"(?:\.\d+)+", r"(?:GET|PUT|POST)\s+/", r"[a-f0-9]{32}"])
def test_linear_shapes_are_not_flagged(pattern: str) -> None:
    assert not audit.static_risk(pattern).risky


def test_a_catastrophic_pattern_is_stopped_at_the_budget() -> None:
    timing = audit.timed_worst_case(r"(a+)+$", budget_ms=50, length=2000)
    assert timing.interrupted or timing.worst_ms >= 50


def test_a_keyword_anchored_pattern_is_probed_after_its_keyword() -> None:
    # Blank runs alone never reach the repeats; the keyword in front of them does.
    timing = audit.timed_worst_case(r"ignore:\s*\s*\s*x", budget_ms=50, length=3000)
    assert timing.interrupted or timing.worst_ms >= 50


def test_a_linear_pattern_stays_far_below_the_budget() -> None:
    timing = audit.timed_worst_case(r"[A-Za-z_][A-Za-z0-9_]*", budget_ms=250, length=5000)
    assert not timing.interrupted
    assert timing.worst_ms < 100 * perf_factor()


def test_an_allowlist_entry_needs_a_rationale(tmp_path: Path) -> None:
    path = tmp_path / "allow.toml"
    path.write_text('[[pattern]]\npattern = "a+"\nrationale = ""\n', encoding="utf-8")
    with pytest.raises(audit.AllowlistError):
        audit.load_allowlist(path)


def test_every_reviewed_pattern_is_still_in_the_product() -> None:
    reviewed = audit.load_allowlist(audit.DEFAULT_ALLOWLIST)
    used = {ref.pattern for ref in audit.collect_patterns("codekavach")}
    assert set(reviewed) - used == set()


def test_every_pattern_in_the_product_is_linear_or_reviewed() -> None:
    # The audit's own budget: every pattern now stays under it, so a regression shows at once.
    rows = audit.audit(
        audit.collect_patterns("codekavach"),
        audit.load_allowlist(REPO_ROOT / "tools/dev/regex_allowlist.toml"),
        budget_ms=audit.DEFAULT_BUDGET_MS * perf_factor(),
    )
    failed = [f"{row.ref.source}: {row.ref.pattern}" for row in rows if row.failed]
    assert len(rows) > 300
    assert failed == []
