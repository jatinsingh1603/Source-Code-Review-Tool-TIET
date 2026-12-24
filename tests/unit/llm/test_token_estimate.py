"""The input estimate follows what a model reported, and says when it does not (ADR-0039)."""

import json
import time
from pathlib import Path

import pytest

from codekavach.config.models.llm import ProviderSettings
from codekavach.core.store.usage import (
    TOKENS_FILE,
    read_token_ratio,
    record_token_ratio,
    share_pace,
)
from codekavach.llm.budget import PlannedCalls, estimate_scan
from codekavach.llm.providers.request import estimate_tokens

PROVIDER = ProviderSettings.model_validate({"kind": "ollama", "model": "m"})
# Bytes of fixed prompts and the tokens a model counted for them (4.4 bytes per token).
SAMPLES = ((7_000, 1_591), (9_900, 2_250), (15_400, 3_500), (22_000, 5_000))


def test_a_measured_ratio_brings_the_estimate_within_two_per_cent() -> None:
    calls = [PlannedCalls(tuple(size for size, _ in SAMPLES), 100)]
    real = sum(tokens for _, tokens in SAMPLES)
    rough = estimate_scan(calls, PROVIDER)
    assert rough.input_basis == "size" and rough.input_tokens > 1.2 * real  # high, never low
    assert "approximate" in rough.describe()
    ratio = real / sum(estimate_tokens(size) for size, _ in SAMPLES)
    close = estimate_scan(calls, PROVIDER, ratio)
    assert close.input_basis == "measured" and close.input_tokens == pytest.approx(real, rel=0.02)
    assert "approximate" not in close.describe()


def test_ten_thousand_prompts_are_estimated_at_once() -> None:
    calls = [PlannedCalls(tuple(range(5_000, 15_000)), 100)]
    started = time.perf_counter()
    estimate_scan(calls, PROVIDER, 0.8)
    assert time.perf_counter() - started < 0.5


def test_the_ratio_is_kept_per_model_and_carried_over(tmp_path: Path) -> None:
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir()
    two.mkdir()
    record_token_ratio(one, "lab", "m-1", 0.7954)
    share_pace(one, two)
    assert read_token_ratio(two, "lab", "m-1") == 0.795
    assert read_token_ratio(two, "lab", "m-2") is None
    for bad in ("[]", "{", json.dumps({"lab m-1": -1}), json.dumps({"lab m-1": True})):
        (two / TOKENS_FILE).write_text(bad, encoding="utf-8")
        assert read_token_ratio(two, "lab", "m-1") is None
