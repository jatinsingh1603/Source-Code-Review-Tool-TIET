"""Wherever a person chooses L1, one plain sentence says that unlisted business terms leave."""

import re
import tomllib
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models import PrivacyLevel, TrustTier
from codekavach.core.notices import L1_SENDS_TERMS

ROOT = Path(__file__).resolve().parents[3]
UI = ROOT / "ui" / "src"
SHOWN = "{L1_SENDS_TERMS}"

pytestmark = pytest.mark.unit


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_the_dashboard_and_the_action_say_the_sentence_of_the_command_line() -> None:
    declared = re.search(r'L1_SENDS_TERMS =\s*"([^"]+)"', _read("ui/src/lib/egress.ts"))
    assert declared is not None and declared.group(1) == L1_SENDS_TERMS
    for page in ("OnboardingPage", "PolicyPage", "InspectPage"):
        assert SHOWN in (UI / "pages" / f"{page}.tsx").read_text(encoding="utf-8"), page
    script = _read("action/run.sh")
    assert script.index(f"::warning::{L1_SENDS_TERMS}") < script.index('run_codekavach "the scan"')


def test_l1_is_out_of_reach_of_a_remote_provider_unless_somebody_lowers_the_floor() -> None:
    floor = Settings().privacy.floor_for_tier
    assert floor(TrustTier.PRIVATE) is PrivacyLevel.L2
    assert floor(TrustTier.PUBLIC) is PrivacyLevel.L3


@pytest.mark.parametrize("name", ["policy.minimal.toml", "policy.bank-strict.toml"])
def test_the_shipped_organisation_policies_forbid_l1(name: str) -> None:
    policy = tomllib.loads(_read(f"docs/examples/{name}"))
    assert PrivacyLevel(policy["privacy"]["min_level"]).at_least(PrivacyLevel.L2)
