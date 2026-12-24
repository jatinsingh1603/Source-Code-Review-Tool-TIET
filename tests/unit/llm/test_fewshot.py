"""The synthetic few-shot bank, its selection and the prompt pin (E23-01)."""

import json

import pytest
from pydantic import ValidationError

from codekavach.config.models.llm import LLMSettings
from codekavach.core.models.payload import PayloadFacts, SanitisedPayload
from codekavach.core.models.text import SanitisedText
from codekavach.llm.prompts.fewshot import (
    FAMILIES,
    HEADING,
    MAX_EXAMPLES,
    ExampleBankError,
    _parse,
    examples_block,
    families_of,
    load_bank,
    select_examples,
)
from codekavach.llm.prompts.loader import PromptNotFoundError, pinned_version
from codekavach.llm.tasks import build_task
from codekavach.llm.tasks.base import CandidateFacts
from tests.support.factories import make_payload

DELIM = "=====CK-test-boundary====="


def _payload(cwe: tuple[int, ...], text: str = "fn_9(var_9)\n") -> SanitisedPayload:
    facts = PayloadFacts(rule="KB-VULN-001", cwe=cwe, sink_family="sql", strategy="slice")
    return make_payload(text=SanitisedText(text + "pass\n" * 3), facts=facts)


def _head(task_name: str, payload: SanitisedPayload, limit: int) -> str:
    task = build_task(task_name, few_shot_limit=limit)
    head, _ = task.render_parts(payload, CandidateFacts.from_payload(payload), delimiter=DELIM)
    return head


def test_the_bank_has_two_synthetic_examples_per_family_at_least() -> None:
    examples, digest = load_bank()
    assert len(digest) == 64
    for family in FAMILIES:
        assert sum(e.family == family for e in examples) >= 2, family
    assert [e.id for e in examples] == sorted(e.id for e in examples)


def test_every_example_is_balanced_between_vulnerable_and_safe_within_its_family() -> None:
    examples, _ = load_bank()
    for family in FAMILIES:
        verdicts = {e.is_vulnerable for e in examples if e.family == family}
        assert verdicts == {True, False}, family


def test_examples_contain_no_real_looking_names_only_stand_ins_and_placeholders() -> None:
    examples, _ = load_bank()
    for example in examples:
        assert "/home/" not in example.slice
        assert "@" not in example.slice
        assert "AKIA" not in example.slice


def test_selection_is_deterministic_capped_and_prefers_the_exact_cwe() -> None:
    first = select_examples((78,), limit=2)
    assert first == select_examples((78,), limit=2)
    assert len(first) == 2
    assert all(78 in e.cwe for e in first)
    assert select_examples((89,), limit=1)[0].cwe == (89,)
    assert len(select_examples((89, 22, 502), limit=99)) == MAX_EXAMPLES
    assert select_examples((89,), limit=0) == ()


def test_a_cwe_outside_every_family_selects_nothing_and_renders_no_block() -> None:
    assert families_of((1234,)) == ()
    assert select_examples((1234,), limit=3) == ()
    assert examples_block(()) == ""
    assert HEADING not in _head("triage", _payload((1234,)), 3)


def test_the_examples_sit_in_the_rubric_before_the_first_delimiter() -> None:
    payload = _payload((89,))
    task = build_task("triage", few_shot_limit=2)
    head, tail = task.render_parts(payload, CandidateFacts.from_payload(payload), delimiter=DELIM)
    assert HEADING in head
    assert DELIM not in head
    assert HEADING not in tail
    assert head.index(HEADING) > head.index("Your task: triage")


def test_two_candidates_of_one_family_share_the_whole_prefix_but_not_the_payload() -> None:
    one = _payload((89,), "fn_1(var_1)\n")
    two = _payload((89,), "fn_2(<SECRET:token:1>)\n")
    assert _head("triage", one, 2) == _head("triage", two, 2)
    assert "fn_1(var_1)" not in _head("triage", one, 2)


def test_turning_examples_off_removes_the_block_and_changes_the_prompt_hash() -> None:
    payload = _payload((89,))
    assert HEADING not in _head("triage", payload, 0)
    off = build_task("triage").prompt_hash
    on = build_task("triage", few_shot_limit=2).prompt_hash
    three = build_task("triage", few_shot_limit=3).prompt_hash
    assert len({off, on, three}) == 3


def test_summarise_has_no_code_and_gets_no_examples() -> None:
    task = build_task("summarise", few_shot_limit=3)
    assert task.prompt_hash == build_task("summarise").prompt_hash
    assert HEADING not in _head("summarise", _payload((89,)), 3)


def test_the_example_text_is_declared_static_for_the_egress_guard() -> None:
    payload = _payload((22,))
    task = build_task("triage", few_shot_limit=2)
    block = task.examples_text(CandidateFacts.from_payload(payload))
    assert block
    assert block in task.static_text(payload)
    assert all(HEADING not in piece for piece in build_task("triage").static_text(payload))


@pytest.mark.parametrize(
    "change",
    [
        {"origin": "benchmark"},
        {"family": "unknown"},
        {"cwe": [79]},
        {"cwe": []},
        {"is_vulnerable": "yes"},
        {"reasoning": ""},
        {"extra": 1},
        {"slice": "fn_1(var_2)\n"},
        {"reasoning": "the value <SECRET:token:1> leaks"},
        {"reasoning": "param 3 is unchecked"},
    ],
)
def test_a_malformed_example_is_refused_without_echoing_it(change: dict[str, object]) -> None:
    raw: dict[str, object] = {
        "id": "x-1",
        "family": "secrets",
        "cwe": [798],
        "origin": "synthetic",
        "slice": "const_a = 1\n",
        "is_vulnerable": False,
        "reasoning": "fine",
    }
    raw.update(change)
    with pytest.raises(ExampleBankError) as caught:
        _parse("x-1.json", json.dumps(raw).encode())
    assert "const_a" not in str(caught.value)


def test_an_example_whose_file_name_disagrees_with_its_id_is_refused() -> None:
    raw = {
        "id": "x-1",
        "family": "secrets",
        "cwe": [798],
        "origin": "synthetic",
        "slice": "a\n",
        "is_vulnerable": True,
        "reasoning": "r",
    }
    with pytest.raises(ExampleBankError):
        _parse("other.json", json.dumps(raw).encode())
    with pytest.raises(ExampleBankError):
        _parse("x-1.json", b"\xff")


def test_a_pin_selects_the_newest_version_not_newer_than_it() -> None:
    assert pinned_version("triage", "v1") == "v1"
    assert pinned_version("triage", "v2") == "v2"
    assert pinned_version("explain", "v2") == "v1"
    with pytest.raises(PromptNotFoundError):
        pinned_version("triage", "version1")


def test_pinning_v1_renders_v1_even_though_v2_exists() -> None:
    assert build_task("triage").prompt_version == "v5"
    assert build_task("triage", version="v1").prompt_version == "v1"
    assert build_task("explain", version="v3").prompt_version == "v1"
    # The shared primer follows the pin too: v2 explains a stand-in for a number, v3 a coarse label.
    older, newer = build_task("explain", version="v1"), build_task("explain")
    assert older.prompt_hash != newer.prompt_hash == build_task("explain", version="v3").prompt_hash


def test_the_settings_default_to_two_examples_and_check_their_bounds() -> None:
    settings = LLMSettings()
    assert settings.few_shot is True
    assert settings.few_shot_examples == 2
    assert settings.prompt_version is None
    assert LLMSettings(prompt_version="v1").prompt_version == "v1"
    with pytest.raises(ValidationError):
        LLMSettings(few_shot_examples=6)
    with pytest.raises(ValidationError):
        LLMSettings(prompt_version="latest")
