"""The privacy score: components, caps, monotonicity (E28-03)."""

from dataclasses import replace

from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.models import PrivacyLevel
from codekavach.privacy.attest import (
    HARNESS_METRICS,
    ScoreInputs,
    compute_privacy_score,
    surface_of,
)

BASE = ScoreInputs(
    payload_levels=(PrivacyLevel.L3, PrivacyLevel.L3),
    repo_pct=2.0,
    budget_ceiling_pct=100.0,
    residual_checked=True,
    residual_occurrences=0,
    tokens_total=10,
    tokens_shared=0,
    chain_ok=True,
)


def points(inputs: ScoreInputs) -> int:
    """The summary score of inputs whose ledger was checked, so there is one."""
    score = compute_privacy_score(inputs).score
    assert score is not None
    return score


def test_components_are_named_and_labelled() -> None:
    score = compute_privacy_score(BASE)
    kinds = {c.name: c.kind for c in score.components}
    assert kinds["level_strength"] == "indicative"
    assert kinds["disclosure_volume"] == "measured"
    assert kinds["naming_channel_index"] == "not_computed"  # no pseudonym in BASE
    assert kinds["placeholders_applied"] == "measured"
    assert kinds["public_surface"] == "indicative"
    assert all(kinds[name] == "not_computed" for name in HARNESS_METRICS)
    assert kinds["budget_usage"] == "not_computed"
    assert 0 <= points(BASE) <= 100


def test_nothing_sent_scores_full() -> None:
    empty = replace(BASE, payload_levels=(), repo_pct=0.0, tokens_total=0)
    assert points(empty) >= 95
    unlisted = compute_privacy_score(replace(empty, residual_checked=False))
    assert unlisted.score == 100
    assert unlisted.component("residual_terms").raw == "no payload to search"


def test_residual_term_caps_score() -> None:
    leaked = compute_privacy_score(replace(BASE, residual_occurrences=3))
    assert points(replace(BASE, residual_occurrences=3)) <= 40
    assert any("residual" in c for c in leaked.caps)


def test_broken_chain_and_budget_cap() -> None:
    assert points(replace(BASE, chain_ok=False)) <= 50
    over = compute_privacy_score(replace(BASE, budget_ceiling_pct=1.0))
    assert points(replace(BASE, budget_ceiling_pct=1.0)) <= 60
    assert over.component("budget_usage").kind == "measured"


def test_weaker_level_scores_lower() -> None:
    assert points(replace(BASE, payload_levels=(PrivacyLevel.L1,))) < points(BASE)


@given(
    pct=st.floats(0, 100),
    shared=st.integers(0, 10),
    occ=st.integers(0, 5),
    level=st.sampled_from(list(PrivacyLevel)),
)
def test_score_is_bounded_and_monotone_in_disclosure(
    pct: float, shared: int, occ: int, level: PrivacyLevel
) -> None:
    a = replace(
        BASE, repo_pct=pct, tokens_shared=shared, residual_occurrences=occ, payload_levels=(level,)
    )
    b = replace(a, repo_pct=min(100.0, pct + 5))
    assert 0 <= points(a) <= 100
    assert points(b) <= points(a)


def test_the_surface_components_count_and_bound_the_naming_index() -> None:
    score = compute_privacy_score(
        replace(
            BASE,
            placeholders_by_subtype=(("email", 2), ("api_key", 3)),
            clear_names=4,
            clear_token_share=0.25,
            naming_cooccurrence=50.0,
        )
    )
    applied = score.component("placeholders_applied")
    assert applied.raw == "api_key 3, email 2" and applied.unit == "count" and applied.value is None
    assert score.component("public_surface").raw == "4 names in clear, 25.0% of payload tokens"
    index = score.component("naming_channel_index")
    assert index.kind == "indicative" and index.value == 0.0 and index.raw == "index 1.00"
    assert (
        compute_privacy_score(replace(BASE, naming_cooccurrence=5.0))
        .component("naming_channel_index")
        .raw
        == "index 0.25"
    )


def test_surface_of_counts_clear_names_and_pseudonyms_but_returns_no_placeholder() -> None:
    text = "def fn_1(param_2):\n    return requests.get(param_2, headers=<SECRET:api_key:1>)\n"
    names, pseudonyms, share = surface_of(text)
    assert names == {"requests", "get", "headers"}
    assert pseudonyms == {"fn_1", "param_2"}
    assert 0.0 < share < 1.0
    assert surface_of("") == (frozenset(), frozenset(), 0.0)


@given(st.lists(st.integers(min_value=0, max_value=10_000), min_size=0, max_size=50))
def test_the_naming_index_stays_within_bounds(counts: list[int]) -> None:
    mean = sum(counts) / len(counts) if counts else None
    component = compute_privacy_score(replace(BASE, naming_cooccurrence=mean)).component(
        "naming_channel_index"
    )
    assert component.value is None or 0.0 <= component.value <= 100.0


def test_no_score_without_a_ledger_to_check() -> None:
    unchecked = compute_privacy_score(replace(BASE, chain_ok=None))
    assert unchecked.score is None
    assert unchecked.caps == ("no ledger entry to verify (no score)",)
    ledger = unchecked.component("ledger_integrity")
    assert (ledger.value, ledger.kind) == (None, "not_computed")
    assert unchecked.component("level_strength").value == 75  # what was measured stays listed
