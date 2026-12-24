"""The attack on names by a model, with a scripted model and values worked out by hand (#282)."""

import json
import logging
import re
from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.payload import PLACEHOLDER_PATTERN
from codekavach.eval import attack_model
from codekavach.eval.attack_model import GIVE_UP_AFTER, Answer, Question, template
from codekavach.eval.attackers import (
    AttackInput,
    MissingTruthError,
    model_identifier,
    require_truth,
)
from codekavach.eval.background import common_names
from codekavach.eval.model_attacks import OfflineAttacker, attack_names
from tests.support.attackers import Names, Scripted, budgeted, guesses, piece

CODE = piece("# file_1\nclass cls_1:\n    def fn_1(self, param_1):\n        return fn_2(param_1)")
MORE = piece("# file_1\ndef fn_2(param_1):\n    var_1 = mod_1.load(param_1)\n    return var_1")
CODE_SENT = piece(CODE.text, ("app.py", 1, 4))
TRUTH = Names(
    {
        "cls_1": "LoanDesk", "fn_1": "score_applicant", "fn_2": "risk_band", "param_1": "applicant",
        "var_1": "row", "mod_1": "ledger",
    }
)  # fmt: skip


def attack(reply: Any, **options: Any) -> dict[str, Any]:
    model = options.pop("model", None) or budgeted(reply)
    found = attack_names(
        [CODE, MORE],
        TRUTH,
        model,
        seeds=options.pop("seeds", (0,)),
        public=lambda name: name in {"load", "self"},
        words=lambda text: set(re.findall(r"\w+", text)),
    )
    assert found is not None
    return found


def test_each_kind_is_scored_as_worked_out_by_hand() -> None:
    found = attack(
        guesses(
            {
                "cls_1": "loan_desk",  # the same words: exact
                "fn_1": "score_customer",  # one word of two
                "fn_2": "risk_band",  # exact
                "param_1": "name",
                "mod_1": "ledger",
                # var_1 is not answered, so it is a miss
            }
        )
    )
    kinds = found["by_kind"]
    assert {kind: row["names"] for kind, row in kinds.items()} == {
        "function": 2, "class": 1, "variable": 1, "parameter": 1, "module": 1,
    }  # fmt: skip
    assert (kinds["class"]["exact"], kinds["class"]["subtoken_f1"]) == (1.0, 1.0)
    assert (kinds["function"]["exact"], kinds["function"]["subtoken_f1"]) == (0.5, 0.75)
    assert kinds["variable"]["character_error_rate"] == 1.0
    assert (found["names"], found["exact"]) == (6, 0.5)
    assert found["subtoken_f1"] == round((1 + 0.5 + 1 + 0 + 1 + 0) / 6, 4)
    assert not found["lower_bound"]


def test_the_floor_is_the_commonest_public_name_of_the_kind() -> None:
    first = {kind: names[0] for kind, names in common_names().items()}
    truth = Names({"fn_1": first["function"], "var_1": "festival_rate"})
    only = piece("def fn_1():\n    var_1 = 1")
    found = attack_names(
        [only], truth, budgeted(guesses({"var_1": "festival_rate", "fn_1": first["function"]})),
        seeds=(0,), public=lambda _name: False, words=lambda _text: set(),
    )  # fmt: skip
    assert found is not None
    assert found["floor"]["exact"] == 0.5 and found["exact"] == 1.0
    assert found["one_guess_advantage"] == 1.0
    assert found["by_kind"]["function"]["floor_exact"] == 1.0


def test_several_pieces_and_names_are_asked_together_under_several_seeds() -> None:
    model = budgeted(guesses({}))
    found = attack(None, model=model, seeds=(0, 1, 2))
    asked = model.attacker.asked  # type: ignore[attr-defined]
    assert len(asked) == 3 and {len(q.hashes) for q in asked} == {2}
    assert set(asked[0].variables["TOKENS"].split(", ")) == set(TRUTH.originals)
    assert asked[0].variables["PUBLIC"] == "load, self"
    assert found["run"]["seeds"] == [0, 1, 2] and found["run"]["calls"] == 3
    assert found["run"]["prompt_sha256"] == sha256_hex(template("names"))


def test_what_the_budget_leaves_unasked_makes_a_lower_bound() -> None:
    everything = guesses(dict(TRUTH.originals))
    model = budgeted(everything, calls=1)
    found = attack(None, model=model, seeds=(0, 1))
    assert found["exact"] == 0.5, "the second repetition was not asked and counts as missed"
    assert found["lower_bound"] and found["run"]["budget_limited"]
    assert (found["run"]["calls"], found["run"]["not_asked"]) == (1, 1)
    few = budgeted(everything, tokens=10)
    assert attack(None, model=few)["exact"] == 0.0 and few.limited and few.calls == 0


def test_an_attacker_that_does_not_answer_has_no_figures() -> None:
    """A rate of zero from a server that is down would read as proof of protection."""
    model = budgeted(lambda _question: Answer(missing="connection"))
    found = model_identifier(
        AttackInput("L3", [CODE_SENT], judge=TRUTH, model=model, seeds=tuple(range(9)))
    )
    assert found["status"] == "no_answer" and found["exact"] is None
    assert "answered no question" in found["reason"] and "connection 3" in found["reason"]
    # It is not asked for ever, and the next attack does not begin again.
    assert model.calls == GIVE_UP_AFTER and found["run"]["without_answer"]["given_up"] == 6
    assert model.fresh().ask(Question("domain", (), ())).missing == "given_up"


def test_an_attack_with_some_answers_missing_is_a_lower_bound() -> None:
    known = guesses(dict(TRUTH.originals))
    replies = iter([Answer(missing="timeout"), Answer(missing="blocked:vault_identifier")])
    model = budgeted(lambda question: next(replies, None) or known(question))
    found = attack(None, model=model, seeds=(0, 1, 2, 3))
    assert (found["exact"], found["lower_bound"]) == (0.5, True)
    assert not found["run"]["budget_limited"]
    assert found["run"]["without_answer"] == {"timeout": 1, "blocked:vault_identifier": 1}
    assert attack(known)["lower_bound"] is False


def test_the_guard_or_a_garbled_answer_is_no_outage() -> None:
    for missing in ("blocked:vault_identifier", "unreadable"):
        model = budgeted(lambda _question, why=missing: Answer(missing=why))  # type: ignore[misc]
        for seed in range(GIVE_UP_AFTER + 2):
            model.ask(Question("rewrite", ("a",), ("x",), seed=seed))
        assert model.calls == GIVE_UP_AFTER + 2


def test_the_same_question_is_asked_once() -> None:
    model = budgeted(guesses({}))
    attack(None, model=model)
    again = model.fresh()
    attack(None, model=again)
    assert (again.calls, again.reused) == (0, 1)


@pytest.mark.parametrize(
    "data",
    [
        None,
        {},
        {"names": "fn_1"},
        {"names": [1, {"token": "fn_1"}, {"token": 3, "guess": "x"}]},
        {"names": [{"token": "fn_99", "guess": "score_applicant"}]},
    ],
)
def test_an_answer_of_another_form_recovers_nothing(data: Any) -> None:
    found = attack(lambda _question: Answer(data, missing=None if data else "unreadable"))
    assert found["exact"] == 0.0 and found["names"] == 6


# --- where there is nothing to attack -------------------------------------------------------------


@pytest.mark.parametrize(
    ("level", "payload", "why"),
    [
        ("L1", piece("def f(): ...", ("a.py", 1, 1)), "in clear"),
        ("L4", piece("cwe: 89"), "abstract facts"),
        ("L3", piece("print(1)", ("a.py", 1, 1)), "no pseudonym"),
    ],
)
def test_a_level_with_nothing_to_attack_says_so(level: str, payload: Any, why: str) -> None:
    model = budgeted(lambda _question: pytest.fail("a question was asked"))
    result = model_identifier(AttackInput(level, [payload], judge=TRUTH, model=model))
    assert result["status"] == "not_applicable" and why in result["reason"]
    assert result["exact"] is None


def test_without_an_attacker_the_attack_is_not_requested() -> None:
    result = model_identifier(AttackInput("L3", [CODE], judge=TRUTH))
    assert result["status"] == "not_requested" and "--attacker-provider" in result["reason"]


@pytest.mark.parametrize(
    "name", ["inference", "reidentification", "model-identifier", "model-domain", "identifier"]
)
def test_an_attack_that_lacks_its_truth_is_a_typed_error(name: str) -> None:
    with pytest.raises(MissingTruthError) as raised:
        require_truth(name, AttackInput("L3", [CODE]))
    assert raised.value.code == "truth_missing" and name in str(raised.value)


# --- nothing recovered is kept --------------------------------------------------------------------


def test_no_result_repr_or_log_holds_a_name(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    model = budgeted(guesses(dict(TRUTH.originals)))
    found = attack(None, model=model)
    question = Question("names", (CODE.payload_hash,), (CODE.text,), {"TOKENS": "fn_1"})
    shown = json.dumps(found) + caplog.text + repr(model) + repr(question)
    shown += repr(AttackInput("L3", [CODE], judge=TRUTH)) + repr(Answer({"names": ["risk_band"]}))
    for original in TRUTH.originals.values():
        assert original not in shown.replace("row_", "")


# --- the wording ----------------------------------------------------------------------------------

PUBLISHED = {
    "names": "0ac66dd0feb33c84f7673bb6e40458308690bb929808e38086db9dc0526acdae",
    "domain": "8955abfd2961affcd67a17619eac153a62e1c89b1c09e949d0dee7cdaf841155",
    "judge": "e3235a8fb7bb524fe3a85b47b778d098fa1c2292e119f926c46b06a68093fa44",
    "rewrite": "45d0ffb22e0a9fb2683db4b73bf8e61a1f80b318fd293ff178ed2c52f0d012c0",
}


@pytest.mark.parametrize("name", list(PUBLISHED))
def test_a_published_wording_does_not_change(name: Any) -> None:
    """A result names the version of its prompt: other words need a new version."""
    assert sha256_hex(template(name)) == PUBLISHED[name]


@pytest.mark.parametrize("name", list(PUBLISHED))
def test_a_wording_shows_placeholders_as_the_tool_writes_them(name: Any) -> None:
    """The attacker is told the real scheme, or it is weaker than the reader it stands for."""
    shown = re.findall(r"<[A-Z][^>\s]*>", template(name))
    assert bool(shown) is (name != "judge")
    assert all(re.fullmatch(PLACEHOLDER_PATTERN, each) for each in shown), shown


def test_the_question_about_names_states_the_scheme_and_the_public_names() -> None:
    question = Question(
        "names", ("a" * 64,), ("",), {"TOKENS": "fn_1, var_2", "PUBLIC": "requests, get"}
    )
    text = question.rendered("CODE-HERE {{TOKENS}}")
    assert "fn_1, var_2" in text and "requests, get" in text
    for prefix in ("fn_", "cls_", "var_", "param_", "field_", "mod_", "const_", "file_"):
        assert f"`{prefix}" in text
    assert "CODE-HERE {{TOKENS}}" in text, "braces in the code are not filled in"
    assert "{{PUBLIC}}" not in text and "{{CODE}}" not in text


def test_the_guard_reads_everything_but_the_wording() -> None:
    """What fills the prompt in is not declared as the tool's own text."""
    question = Question("judge", (), (), {"REFERENCE": "a retail bank", "GUESS": "a shop"})
    static = attack_model._Task(question).static_text(None)  # type: ignore[arg-type]
    assert not any("retail bank" in part or "a shop" in part for part in static)
    assert "".join(static) in template("judge").replace("{{REFERENCE}}", "").replace(
        "{{GUESS}}", ""
    ).replace("{{CODE}}", "")


def test_the_offline_attacker_gives_the_same_answer_twice() -> None:
    attacker = OfflineAttacker(lambda _texts: ["banking"])
    question = Question("names", (), (), {"TOKENS": "fn_1, var_7, file_2"})
    first, second = attacker.ask(question), attacker.ask(question)
    assert first == second and first.data is not None
    assert [row["token"] for row in first.data["names"]] == ["fn_1", "var_7"]
    assert Scripted(attacker.ask).ask(question) == first
    assert Settings().eval.allow_remote_attacker is False
