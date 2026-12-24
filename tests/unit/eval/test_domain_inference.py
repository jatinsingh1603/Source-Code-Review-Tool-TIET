"""What a model says the code is for, against closed labels and a rubric (#282)."""

from typing import Any

import pytest

from codekavach.eval.attack_model import Answer, Question
from codekavach.eval.attackers import AttackInput, model_domain
from codekavach.eval.datasets.layouts import DatasetError, load_dataset, resolve_dataset
from codekavach.eval.domain import LABELS, DomainTruth, entities_found, rubric_points
from tests.support.attackers import budgeted, piece

TRUTH = DomainTruth(
    "banking", "bank", "core-banking", ("account", "loan", "cheque", "fee"), "A retail bank."
)
PIECES = [piece(f"def fn_{n}(): ...", ("a.py", n, n)) for n in range(1, 4)]
GUESS = {
    "sector": ["retail", "banking", "insurance"],
    "organisation_type": ["bank"],
    "purpose": ["accounting", "booking", "e-learning"],
    "entities": ["Bank Accounts", "Loans", "customer"],
    "summary": "It scores loans for a bank.",
}
RUBRIC = {"domain": 3, "purpose": 2, "entities": 1, "rules": 0}


def attack(rubric: Any = RUBRIC, guess: Any = GUESS, seeds: tuple[int, ...] = (0, 1)) -> Any:
    questions: list[Question] = []

    def reply(question: Question) -> Answer:
        questions.append(question)
        data = guess if question.name == "domain" else rubric
        return Answer(data, missing=None if data else "unreadable")

    result = model_domain(
        AttackInput("L3", PIECES, domain=TRUTH, model=budgeted(reply), seeds=seeds)
    )
    return result, questions


def test_the_labels_are_scored_first_and_among_the_first_three() -> None:
    result, _ = attack()
    assert (result["sector"]["top1"], result["sector"]["top3"]) == (0.0, 1.0)
    assert result["organisation_type"]["top1"] == 1.0
    assert result["organisation_type"]["one_guess_advantage"] == 1.0
    assert (result["purpose"]["top1"], result["purpose"]["top3"]) == (0.0, 0.0)
    # One guess in fifteen labels is right by chance: (0 - 1/15) / (14/15).
    assert result["purpose"]["one_guess_advantage"] == pytest.approx(-1 / 14, abs=1e-4)
    # "account" is in "Bank Accounts" and "loan" in "Loans"; cheque and fee are not named.
    assert result["entities_recall"] == 0.5


def test_the_judge_compares_the_two_texts_and_its_rubric_is_named() -> None:
    result, questions = attack()
    rubric = result["rubric"]
    assert rubric["score"] == 0.5 and rubric["by_criterion"]["purpose"] == round(2 / 3, 4)
    assert (rubric["version"], rubric["judge_model"]) == ("v1", "scripted-1")
    assert (rubric["judged"], rubric["not_judged"]) == (2, 0)
    assert rubric["human_agreement"] == "not collected"
    judged = [question for question in questions if question.name == "judge"]
    assert judged[0].variables == {"REFERENCE": TRUTH.description, "GUESS": GUESS["summary"]}
    assert judged[0].texts == (), "the judge sees no payload"


@pytest.mark.parametrize(
    "rubric",
    [None, {}, {**RUBRIC, "rules": 4}, {**RUBRIC, "rules": -1}, {**RUBRIC, "rules": "3"},
     {**RUBRIC, "rules": True}],
)  # fmt: skip
def test_a_rubric_that_is_not_filled_in_gives_no_score(rubric: Any) -> None:
    assert rubric_points(rubric or {}) is None
    result, _ = attack(rubric)
    assert result["rubric"]["score"] is None and result["rubric"]["not_judged"] == 2


def test_no_readable_answer_is_no_figure() -> None:
    result, questions = attack(guess=None)
    assert result["status"] == "no_answer" and result["sector_top1"] is None
    assert not [question for question in questions if question.name == "judge"]


def test_an_answer_of_another_form_scores_nothing() -> None:
    result, questions = attack(guess={"sector": "banking", "entities": [1], "summary": 3})
    assert result["sector_top1"] == 0.0 and result["entities_recall"] == 0.0
    assert not [question for question in questions if question.name == "judge"]


def test_only_the_first_ten_objects_count() -> None:
    assert entities_found(["thing"] * 10 + ["loan"], TRUTH.entities) == 0
    assert entities_found(["", "cheques"], TRUTH.entities) == 1


def test_the_bundled_corpora_describe_themselves() -> None:
    """One bank and one that is not a bank, each with its own reference."""
    bank, shop = (resolve_dataset(name).domain for name in ("kavachbank", "demo-shopfront"))
    assert bank is not None and shop is not None
    assert (bank.sector, shop.sector) == ("banking", "retail")
    for truth in (bank, shop):
        for name, known in LABELS.items():
            assert getattr(truth, name) in known
        assert len(truth.entities) >= 5 and len(truth.description) > 100
    assert resolve_dataset("kavachbank").is_truth("ground-truth/domain.yaml")


@pytest.mark.parametrize(
    "text",
    [
        "sector: aerospace\n",
        "- 1\n",
        "sector: banking\norganisation_type: bank\npurpose: booking\n",
    ],
)
def test_a_malformed_reference_is_refused(text: str, tmp_path: Any) -> None:
    truth = tmp_path / "ground-truth"
    truth.mkdir()
    (truth / "manifest.yaml").write_text("application: {name: x}\nplanted_vulnerabilities: []\n")
    (truth / "domain.yaml").write_text(text)
    with pytest.raises(DatasetError, match=r"domain\.yaml"):
        load_dataset(tmp_path)


def test_without_a_reference_there_is_nothing_to_score() -> None:
    model = budgeted(lambda _question: pytest.fail("a question was asked"))
    result = model_domain(AttackInput("L3", PIECES, model=model))
    assert result["status"] == "not_applicable" and "describe" in result["reason"]
