"""The VS Code extension describes the privacy levels as the product applies them.

It called L1 "Heavily abstracted" and L4 "Redacted code with more context". A user who chose L1 for
more privacy would have sent whole files with only secrets and personal data replaced.
"""

import json
import re
from pathlib import Path

import pytest

from codekavach.core.models.enums import PrivacyLevel
from codekavach.privacy.levels import LEVEL_PLANS

EXTENSION = Path(__file__).resolve().parents[3] / "extensions" / "vscode"
STRICTEST_FIRST = [level.value for level in sorted(PrivacyLevel, reverse=True)]
EXPECTED = [(name, LEVEL_PLANS[PrivacyLevel(name)].description) for name in STRICTEST_FIRST]

pytestmark = pytest.mark.unit


def test_the_picker_lists_the_levels_strictest_first_with_their_meaning() -> None:
    source = (EXTENSION / "src" / "levels.ts").read_text(encoding="utf-8")
    shown = re.findall(r'label: "(L\d)", description: "([^"]+)"', source)
    assert shown == EXPECTED
    extension = (EXTENSION / "src" / "extension.ts").read_text(encoding="utf-8")
    assert "LEVELS.map(" in extension
    assert not re.search(r'label: "L\d"', extension), "the levels are described in one place"


def test_the_setting_describes_each_value() -> None:
    manifest = json.loads((EXTENSION / "package.json").read_text(encoding="utf-8"))
    setting = manifest["contributes"]["configuration"]["properties"]["codekavach.privacyLevel"]
    assert list(zip(setting["enum"], setting["enumDescriptions"], strict=True)) == EXPECTED
    assert setting["default"] == PrivacyLevel.L3.value
