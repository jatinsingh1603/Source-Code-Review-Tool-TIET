"""The scan budget: the worst case is reserved before a request goes (E22-03)."""

import threading
import time
from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.config.models.llm import BudgetSettings, ProviderSettings
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.text import SanitisedText
from codekavach.llm.budget import (
    PlannedCalls,
    Prices,
    Reservation,
    ScanBudget,
    estimate_scan,
    prices_for,
)
from codekavach.llm.preflight import preflight
from codekavach.llm.providers.base import Usage
from tests.support.factories import make_payload

PRICED = {"price_input_per_mtok": 1.0, "price_output_per_mtok": 10.0}


def provider(**fields: Any) -> ProviderSettings:
    return ProviderSettings.model_validate(
        {"kind": "openai-compatible", "model": "m", "base_url": "https://llm.example.org", **fields}
    )


def budget(prices: Prices | None = None, **limits: Any) -> ScanBudget:
    return ScanBudget(BudgetSettings(**limits), prices or Prices())


@pytest.mark.parametrize(
    ("limits", "name"),
    [
        ({"max_requests": 1}, "max_requests"),
        ({"max_total_input_tokens": 199}, "max_total_input_tokens"),
        ({"max_total_output_tokens": 99}, "max_total_output_tokens"),
        ({"max_cost_usd": 0.001}, "max_cost_usd"),
    ],
)
def test_a_request_whose_worst_case_would_pass_a_limit_is_not_sent(
    limits: dict[str, Any], name: str
) -> None:
    need = Reservation(100, 50)  # 0.0006 dollars at the prices below
    spent = budget(prices_for(provider(**PRICED)), **limits)
    assert spent.reserve(need) is None
    spent.settle(need, Usage(100, 50))
    assert spent.reserve(need) == name
    assert spent.stopped_by == name
    # the first refusal ends the requests, so the result does not depend on the order of sizes
    assert spent.reserve(Reservation(0, 0)) == name


def test_what_was_not_used_is_given_back() -> None:
    spent = budget(max_total_output_tokens=1000)
    for _ in range(9):
        need = Reservation(10, 600)
        assert spent.reserve(need) is None
        spent.settle(need, Usage(10, 50))
    assert spent.reserve(Reservation(10, 600)) == "max_total_output_tokens"
    assert spent.output_tokens == 450


def test_several_workers_together_never_pass_a_limit() -> None:
    """Without the reservation, eight requests of 100 would all see 0 of 1000 used."""
    spent = budget(max_total_output_tokens=1000)
    out = 0
    highest = 0
    lock = threading.Lock()

    def worker() -> None:
        nonlocal out, highest
        need = Reservation(1, 300)
        while spent.reserve(need) is None:
            with lock:
                out += 300
                highest = max(highest, out + spent.output_tokens)
            time.sleep(0.001)
            with lock:
                out -= 300
                spent.settle(need, Usage(1, 100))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
        assert not thread.is_alive()
    assert highest <= 1000
    # and the room the requests did not use was not lost: the same number as one worker sends
    assert spent.requests == 8
    assert spent.output_tokens == 800


def test_an_optional_second_request_does_not_end_the_scan() -> None:
    spent = budget(max_total_output_tokens=100)
    assert spent.reserve(Reservation(1, 200), final=False) == "max_total_output_tokens"
    assert spent.stopped_by is None
    assert spent.reserve(Reservation(1, 50)) is None


def test_the_summary_request_goes_on_where_the_review_stopped() -> None:
    first = budget(max_requests=2)
    need = Reservation(1, 1)
    first.reserve(need)
    first.settle(need, Usage(5, 6))
    second = budget(max_requests=2)
    second.resume(first.summary())
    assert (second.requests, second.input_tokens, second.output_tokens) == (1, 5, 6)
    assert second.reserve(need) is None
    second.settle(need, Usage(5, 6))
    assert second.reserve(need) == "max_requests"
    third = budget()
    third.resume(second.summary())
    assert third.reserve(need) == "max_requests"


def test_a_cost_needs_both_prices() -> None:
    assert prices_for(provider(price_input_per_mtok=1.0)).cost(10, 10) is None
    assert prices_for(provider(options=PRICED)) == prices_for(provider(**PRICED))
    assert prices_for(provider(**PRICED)).cost(1_000_000, 100_000) == 2.0


# --- the estimate -------------------------------------------------------------------------------


def test_the_estimate_counts_calls_and_says_cost_unknown_without_prices() -> None:
    calls = [PlannedCalls((350, 700), 1000)]
    unknown = estimate_scan(calls, provider())
    assert (unknown.requests, unknown.input_tokens, unknown.output_tokens) == (2, 300, 2000)
    assert unknown.cost_usd is None and "cost unknown" in unknown.describe()
    assert estimate_scan(calls, provider(**PRICED)).cost_usd == pytest.approx(0.0203)


def _settings(**llm: Any) -> Settings:
    return Settings.model_validate({"llm": {"verify": "off", **llm}})


def test_the_estimate_reads_the_real_payload_size() -> None:
    small = make_payload(text=SanitisedText("x = 1\n"), line_map=())
    large = make_payload(text=SanitisedText("x = 1\n" * 2000), line_map=())
    settings = _settings(tasks=["triage"])
    first = preflight([small], settings, provider()).estimate
    second = preflight([large], settings, provider()).estimate
    assert second.input_tokens - first.input_tokens == pytest.approx(6 * 1999 / 3.5, abs=2)


def test_the_estimate_follows_the_settings() -> None:
    payloads = [make_payload() for _ in range(4)]
    combined = preflight(payloads, _settings(), provider()).estimate
    assert combined.requests == 4
    separate = preflight(payloads, _settings(review_mode="separate"), provider()).estimate
    assert separate.requests == 12  # triage, explain and remediate for each
    classified = _settings(tasks=["triage", "explain", "remediate", "classify"])
    assert preflight(payloads, classified, provider()).estimate.requests == 8
    sampled = preflight(payloads, _settings(consensus=3), provider()).estimate
    assert sampled.requests == 12
    room = preflight(payloads, _settings(max_output_tokens=100), provider()).estimate
    assert room.output_tokens == 400


def test_the_estimate_counts_the_second_looks_a_scan_may_make() -> None:
    payloads = [make_payload() for _ in range(4)]
    half = preflight(payloads, _settings(verify="auto"), provider()).estimate
    assert half.requests == 6  # llm.verify_share is one half
    every = _settings(verify="auto", verify_share=1.0, consensus=3)
    assert preflight(payloads, every, provider()).estimate.requests == 16
    none = _settings(verify="auto", verify_share=0.0)
    assert preflight(payloads, none, provider()).estimate.requests == 4


def test_the_estimate_names_the_limit_it_would_pass() -> None:
    payloads = [make_payload() for _ in range(4)]
    settings = _settings(budget={"max_requests": 3, "max_cost_usd": 1.0})
    assert preflight(payloads, settings, provider()).limit == "max_requests"
    roomy = _settings(budget={"max_requests": 4})
    assert preflight(payloads, roomy, provider()).limit is None


def test_an_abstract_payload_is_planned_as_its_own_task() -> None:
    abstract = make_payload(level=PrivacyLevel.L4, line_map=())
    assert preflight([abstract], _settings(), provider()).estimate.requests == 1
