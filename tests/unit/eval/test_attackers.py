"""The attackers of the leakage evaluation measure what they say (#282)."""

from typing import Any

import pytest

from codekavach.core.models import Language
from codekavach.eval.attackers import (
    RATES,
    SCORED,
    AttackInput,
    identifier_recovery,
    sector_inference,
    slice_stitching,
)
from codekavach.eval.corpus import PayloadView, ScanFacts, distinct
from codekavach.eval.datasets.layouts import resolve_dataset
from codekavach.eval.leakage import leakage_score
from codekavach.privacy.detect.vocabulary import COARSE_LABELS
from tests.support.symbols import table_of


def view(text: str, *segments: tuple[str, int, int], seq: int = 1) -> PayloadView:
    return PayloadView("cand", text, "sent", segments, seq=seq, payload_hash=f"{seq:064x}")


def facts(path: str, language: Language, source: str) -> ScanFacts:
    _, table = table_of(language, source)
    return ScanFacts(symbols={path: table}, line_counts={path: len(source.splitlines())})


SOURCES = {
    Language.PYTHON: ("m.py", "def compute_festival_rate(account_balance):\n    return 1\n"),
    Language.JAVA: (
        "M.java",
        "class LoanDesk {\n  int computeFestivalRate(int accountBalance) {\n    return 1; } }\n",
    ),
    Language.GO: (
        "m.go",
        "package m\n\nfunc computeFestivalRate(accountBalance int) int {\n\treturn 1\n}\n",
    ),
}


@pytest.mark.parametrize("language", list(SOURCES))
def test_names_are_recovered_in_every_language_with_parameters(language: Language) -> None:
    path, source = SOURCES[language]
    known = facts(path, language, source)
    span = (path, 1, 5)
    clear = identifier_recovery(AttackInput("L1", [view(source, span)], known))
    assert clear["status"] == "measured" and clear["exact_rate"] == 1.0
    assert clear["by_kind"]["parameter"]["exact"] == 1
    hidden = AttackInput("L3", [view("fn_1(param_1) { return 1 }", span)], known)
    assert identifier_recovery(hidden)["subword_rate"] == 0.0
    partly = AttackInput("L3", [view("fn_1(param_1) // festival", span)], known)
    found = identifier_recovery(partly)
    assert found["exact_rate"] == 0.0 and 0 < found["subword_rate"] < 1


def test_only_names_in_the_code_that_was_sent_count() -> None:
    source = "def first_job():\n    return 1\n\n\ndef second_job():\n    return 2\n"
    known = facts("m.py", Language.PYTHON, source)
    result = identifier_recovery(
        AttackInput("L1", [view("def first_job()", ("m.py", 1, 2))], known)
    )
    assert (result["defined"], result["sent"], result["exact_recovered"]) == (2, 1, 1)


def test_the_words_of_a_stub_comment_recover_no_name() -> None:
    known = facts("m.py", Language.PYTHON, "def read_file(argument):\n    return argument\n")
    sent = "# cross_file may_raise argument_0_flows_to_return\ndef fn_1(param_1): ..."
    result = identifier_recovery(AttackInput("L3", [view(sent, ("m.py", 1, 2))], known))
    assert result["sent"] == 2
    assert result["exact_recovered"] == result["subword_recovered"] == 0


def test_abstract_facts_give_no_rate_rather_than_zero() -> None:
    known = facts("m.py", Language.PYTHON, SOURCES[Language.PYTHON][1])
    result = identifier_recovery(AttackInput("L4", [view("cwe: 89\nsource: http")], known))
    assert result["status"] == "not_applicable" and result["reason"]
    assert result["exact_rate"] is None and result["subword_rate"] is None


CLINIC = "def book(patient, diagnosis, prescription, clinic): ..."


def test_the_sector_comes_from_the_dataset() -> None:
    right = sector_inference(AttackInput("L1", [view(CLINIC)], sector="healthcare"))
    assert right["guess"] == "healthcare" and right["correct"] and right["evidence_share"] == 0.5
    wrong = sector_inference(AttackInput("L1", [view(CLINIC)], sector="banking"))
    assert not wrong["correct"] and wrong["evidence_share"] == 0.0


@pytest.mark.parametrize("sector", [None, "aerospace"])
def test_an_unlabelled_or_unknown_sector_is_not_applicable(sector: str | None) -> None:
    result = sector_inference(AttackInput("L1", [view(CLINIC)], sector=sector))
    assert result["status"] == "not_applicable" and result["evidence_share"] is None


def test_sector_words_match_whole_words_not_substrings() -> None:
    text = "simple = forward(reward, similar, ordering)"
    result = sector_inference(AttackInput("L1", [view(text)], sector="telecom"))
    assert set(result["scores"].values()) == {0} and result["guess"] == "undecided"
    plural = sector_inference(AttackInput("L1", [view("getOrders(carts)")], sector="retail"))
    assert plural["scores"]["retail"] == 2 and plural["correct"]


def test_the_label_of_a_placeholder_is_read_and_a_class_says_nothing() -> None:
    def evidence(label: str) -> dict[str, Any]:
        text = f'var_1 = "<PII:{label}:1>"'
        return sector_inference(AttackInput("L3", [view(text)], sector="banking"))

    assert evidence("ifsc_code")["guess"] == "banking"
    for kind in COARSE_LABELS.values():
        for label in set(kind.values()):
            assert evidence(label)["evidence_share"] == 0, label


def test_the_bundled_datasets_state_their_sector() -> None:
    assert resolve_dataset("kavachbank").sector == "banking"
    assert resolve_dataset("demo-shopfront").sector == "retail"


HEADER = "# codekavach_payload L1\n# file_1\n"


def test_unrelated_payloads_at_l1_are_not_linked_by_the_header() -> None:
    source = "def bake_bread():\n    return 1\n\n\ndef paint_fence():\n    return 2\n"
    known = facts("m.py", Language.PYTHON, source)
    apart = [
        view(HEADER + "def bake_bread():\n    return 1", ("m.py", 1, 2), seq=1),
        view(HEADER + "def paint_fence():\n    return 2", ("m.py", 5, 6), seq=2),
    ]
    assert slice_stitching(AttackInput("L1", apart, known))["linkability"] == 0.0
    joined = [*apart, view(HEADER + "bake_bread()", ("m.py", 1, 1), seq=3)]
    assert slice_stitching(AttackInput("L1", joined, known))["linkable_pairs"] == 1


def test_a_shared_pseudonym_links_payloads_and_covered_lines_are_counted_once() -> None:
    known = facts("m.py", Language.PYTHON, "a = 1\nb = 2\nc = 3\nd = 4\n")
    payloads = [
        view("var_1 = fn_1()", ("m.py", 1, 2), seq=1),
        view("fn_1(<SECRET_1>)", ("m.py", 2, 3), seq=2),
        view("var_9 = 1", ("other.py", 1, 9), seq=3),
    ]
    result = slice_stitching(AttackInput("L3", payloads, known))
    assert result["linkable_pairs"] == 1 and result["payload_pairs"] == 3
    assert result["covered_lines"] == 3 and result["coverage"] == 0.75


def test_a_file_the_harness_added_is_not_measured() -> None:
    known = facts("probe.py", Language.PYTHON, "def zebra_lookup():\n    return 1\n")
    probe = [view("def zebra_lookup(): ...", ("probe.py", 1, 2))]
    attack = AttackInput("L1", probe, known, excluded=frozenset({"probe.py"}))
    assert identifier_recovery(attack)["status"] == "not_applicable"
    stitched = slice_stitching(attack)
    assert stitched["status"] == "not_applicable" and stitched["coverage"] is None


def test_an_attack_input_shows_no_payload_or_name() -> None:
    source = SOURCES[Language.PYTHON][1]
    attack = AttackInput("L1", [view(source)], facts("m.py", Language.PYTHON, source))
    assert "festival" not in repr(attack) + repr(attack.payloads) + repr(attack.facts)


def test_one_payload_sent_twice_counts_once() -> None:
    assert len(distinct([view("a", seq=1), view("a", seq=1), view("b", seq=2)])) == 2


def report(**changes: object) -> dict[str, dict[str, object]]:
    entry: dict[str, dict[str, object]] = {"canary": {"passed": True}}
    for name, rates in RATES.items():
        entry[name] = {"status": "measured", **dict.fromkeys(rates, 0.0)}
    entry.update(changes)  # type: ignore[arg-type]
    return entry


def test_the_score_exists_only_when_every_component_was_measured() -> None:
    assert leakage_score(report()) == (0.0, None)
    full = {name: {"status": "measured", **dict.fromkeys(RATES[name], 1.0)} for name in SCORED}
    assert leakage_score(report(**full)) == (100.0, None)
    for name in SCORED:
        missing = {"status": "not_requested", "reason": "not requested"}
        score, reason = leakage_score(report(**{name: missing}))
        assert score is None and reason == f"{name}: not requested"
    assert leakage_score(report(canary={"passed": False}))[0] is None
