"""Whether a payload points to its project among many (#282)."""

import pytest

from codekavach.eval.attackers import AttackInput, reidentification
from codekavach.eval.background import SAMPLES, sample_projects, standard_library
from codekavach.eval.datasets.layouts import resolve_dataset
from codekavach.eval.reidentification import reidentify, shape_of
from tests.support.attackers import piece

PUBLIC = {"def", "return", "import", "json", "loads", "open", "read", "for", "in", "if", "print"}
PROJECT = '''import json


def load_tariffs(path):
    """Every tariff."""
    return json.loads(open(path).read())  # all of them
'''
SENT = '''import json


def fn_1(param_1):
    """xxxxx xxxxxx."""
    return json.loads(open(param_1).read())
'''
OTHERS = {
    "loop": "for item in rows:\n    if item > 3:\n        print(item + 1)\n",
    "math": "def f(a, b):\n    return a * b + a / b - a ** b\n",
}


def public(name: str) -> bool:
    return name in PUBLIC


def test_hiding_names_does_not_change_the_shape() -> None:
    assert shape_of(PROJECT, public) == shape_of(SENT, public)
    assert shape_of("x = <SECRET:api_key:1>", public) == shape_of("key = 'abc'", public)
    assert shape_of("a b", public) == {}


def test_the_project_is_first_among_unlike_ones() -> None:
    result = reidentify([SENT], PROJECT, OTHERS, public)
    assert (result["projects"], result["median_rank"], result["smallest_k"]) == (3, 1, 1)
    assert result["top1_rate"] == 1.0 and result["one_guess_advantage"] == 1.0
    # One payload is one observation: it does not show that every one would be recognised.
    assert result["top1"]["ci95"] == [0.025, 1.0]


def test_a_twin_makes_two_candidates() -> None:
    result = reidentify([SENT], PROJECT, {**OTHERS, "fork": PROJECT}, public)
    assert result["smallest_k"] == 2 and result["top1_rate"] == 0.0
    assert result["median_rank"] == 1 and result["top10"]["rate"] == 1.0


def test_a_payload_that_shares_nothing_has_the_last_rank() -> None:
    result = reidentify(["cwe: 89"], PROJECT, OTHERS, public)
    assert (result["median_rank"], result["smallest_k"], result["top1_rate"]) == (3, 3, 0.0)
    assert result["mean_reciprocal_rank"] == pytest.approx(1 / 3, abs=1e-4)


def test_the_background_is_public_and_leaves_the_project_out() -> None:
    assert len(standard_library()) > 40
    samples = sample_projects(resolve_dataset("kavachbank").root)
    assert set(samples) == {f"sample/{name}" for name in SAMPLES} - {"sample/kavachbank"}


def test_a_level_without_code_and_a_scan_without_source_are_not_applicable() -> None:
    facts = reidentification(AttackInput("L4", [piece("cwe: 89")], sources={"a.py": PROJECT}))
    assert facts["status"] == "not_applicable" and "abstract" in facts["reason"]
    stored = reidentification(AttackInput("L3", [piece(SENT, ("a.py", 1, 6))]))
    assert stored["status"] == "not_applicable" and stored["top1_rate"] is None
