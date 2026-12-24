"""The four measures of rewritten code, and the attack that uses them (#282)."""

import math

import pytest

from codekavach.core.models import Language
from codekavach.eval.attack_model import Answer
from codekavach.eval.attackers import AttackInput, model_reconstruction
from codekavach.eval.reconstruction import (
    bleu,
    compare,
    data_flow,
    data_flow_match,
    syntax_match,
    tokens_of,
)
from tests.support.attackers import budgeted, piece

ORIGINAL = "def fee(amount):\n    # two percent\n    charge = amount * 2\n    return charge\n"
HIDDEN = "def fn_1(param_1):\n    var_1 = param_1 * 2\n    return var_1\n"


def test_bleu_against_a_value_worked_out_by_hand() -> None:
    # One of two single tokens matches, no pair: exp((ln 1/2 + ln (0+1)/(1+1)) / 2) = 1/2.
    assert bleu(["a", "b"], ["a", "c"]) == pytest.approx(0.5)
    # A rewrite half as long is cut by exp(1 - 2/1).
    assert bleu(["a"], ["a", "b"]) == pytest.approx(math.exp(-1))
    assert bleu([], ["a"]) == bleu(["x"], ["a"]) == 0.0
    # ``return`` weighs five: 5 of 6 instead of 1 of 2, and again half of the pair by smoothing.
    weighted = bleu(["return", "b"], ["return", "c"], keyword_weight=5)
    assert weighted == pytest.approx(math.sqrt(5 / 6 * 1 / 2))


def test_the_same_code_scores_one_on_every_component() -> None:
    assert compare(ORIGINAL, ORIGINAL, Language.PYTHON) == pytest.approx(
        {"ngram": 1.0, "weighted_ngram": 1.0, "syntax": 1.0, "data_flow": 1.0}
    )


def test_hidden_names_cost_words_and_not_structure() -> None:
    parts = compare(HIDDEN, ORIGINAL, Language.PYTHON)
    assert parts["syntax"] == 1.0 and parts["data_flow"] == 1.0
    assert parts["ngram"] is not None and 0 < parts["ngram"] < 0.7
    assert parts["weighted_ngram"] is not None and parts["weighted_ngram"] > parts["ngram"]


def test_data_flow_follows_assignments_whatever_the_names() -> None:
    assert data_flow("a = b + c\nd = a") == {(2, 0): 1, (2, 1): 1, (3, 2): 1}
    assert data_flow("x = y + z\nw = x") == data_flow("a = b + c\nd = a")
    assert data_flow("if a == b: pass") == {} and data_flow_match("a = b", "print(1)") is None
    assert data_flow_match("a = b", "a = b\nc = a") == 0.5


def test_a_language_without_a_parser_has_no_syntax_score() -> None:
    assert syntax_match("a", "a", None) is None
    assert tokens_of("a # b\n// c\n+ 'text'") == ["a", "+", "'text'"]


def attack(code: object) -> dict[str, object]:
    model = budgeted(lambda _question: Answer({"code": code}))
    header = "# codekavach_payload L3\n# file_1\n"
    payload = piece(header + HIDDEN, ("fees.py", 1, 4))
    return model_reconstruction(
        AttackInput("L3", [payload], sources={"fees.py": ORIGINAL}, model=model, seeds=(0, 1))
    )


def test_what_the_model_adds_stands_beside_what_was_sent() -> None:
    right = attack(ORIGINAL)
    assert right["rewrite"] == {
        "ngram": 1.0, "weighted_ngram": 1.0, "syntax": 1.0, "data_flow": 1.0,
    }  # fmt: skip
    sent = right["as_sent"]
    assert isinstance(sent, dict) and sent["ngram"] < 1.0 and sent["syntax"] == 1.0
    assert attack(None)["ngram"] == 0.0


def test_code_in_clear_and_abstract_facts_are_not_rewritten() -> None:
    model = budgeted(lambda _question: pytest.fail("a question was asked"))
    for level, payload in (
        ("L1", piece(ORIGINAL, ("fees.py", 1, 4))),
        ("L4", piece("cwe: 1")),
    ):
        result = model_reconstruction(AttackInput(level, [payload], model=model))
        assert result["status"] == "not_applicable" and result["ngram"] is None
