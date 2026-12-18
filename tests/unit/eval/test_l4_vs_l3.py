"""The ``l4_vs_l3`` ablation (E27-02, #255): offline only, same candidates at both levels."""

import pytest

from codekavach.eval.datasets.layouts import resolve_dataset
from codekavach.eval.detection import L4_VS_L3, compare_levels


def test_the_ablation_refuses_a_remote_provider() -> None:
    with pytest.raises(ValueError, match="offline only"):
        compare_levels(resolve_dataset("kavachbank").limited(1), provider="openai")


def test_the_ablation_compares_l3_with_l4_on_the_mock_provider() -> None:
    result = compare_levels(resolve_dataset("kavachbank").limited(3))
    assert result["ablation"] == L4_VS_L3
    assert result["levels"] == ["L3", "L4"]
    assert result["candidates"] > 0
    counted = (
        result["agreement"]
        + result["flips_to_vulnerable"]
        + result["flips_to_not_vulnerable"]
        + result["abstained"]
    )
    assert counted <= result["candidates"]
    sent = result["sent"]
    assert sent["L4"]["payloads"] > 0
    assert set(sent["L3"]) == {"payloads", "characters"}
