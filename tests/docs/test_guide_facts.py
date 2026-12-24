"""Statements the guides make about privacy levels and about other pages are true (#292)."""

import re
from pathlib import Path

import pytest

from codekavach.core.models.enums import PrivacyLevel

ROOT = Path(__file__).resolve().parents[2]
ORDER = [level.value for level in sorted(PrivacyLevel, key=lambda level: level.strictness)]
MISSING = re.compile(
    r"\]\((?!https?:)([^)#\s]+)(?:#[^)]*)?\)[^.|]{0,60}(?:not written yet|not yet written)"
)


def _sentence(page: str, pattern: str) -> list[str]:
    found = re.search(pattern, (ROOT / page).read_text(encoding="utf-8"))
    assert found, f"{page} no longer states the strictness order"
    return re.findall(r"L[0-4]", found.group(0))


@pytest.mark.parametrize(
    ("page", "pattern", "strictest_first"),
    [
        ("README.md", r"from the strictest to the most open it is [^.]*", True),
        ("docs/guide/user-guide.md", r"L0 is the strictest, then [^.]*", True),
        ("docs/guide/cli.md", r"The strictness order is L1[^.]*?then L0", False),
        ("docs/guide/privacy-policy.md", r"from least to most strict as `[^`]*`", False),
        ("docs/ARCHITECTURE.md", r"\"the stricter wins\" use `[^`]*`", False),
    ],
)
def test_each_page_gives_the_order_the_code_uses(
    page: str, pattern: str, strictest_first: bool
) -> None:
    assert _sentence(page, pattern) == (ORDER[::-1] if strictest_first else ORDER)


def test_no_page_calls_a_document_missing_that_exists() -> None:
    wrong = [
        f"{path.relative_to(ROOT)}: {target}"
        for path in [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")]
        for target in MISSING.findall(path.read_text(encoding="utf-8"))
        if (path.parent / target).exists()
    ]
    assert wrong == []
    assert MISSING.findall("The [threat model](docs/THREAT_MODEL.md) is not written yet.")


@pytest.mark.parametrize(
    "topic",
    [
        "serve init-admin",
        "CODEKAVACH_SERVER_KEY",
        "deploy.md#openid-connect-sign-in",
        "hosted-mode.md#api-and-workers-in-separate-processes",
        "retention period",
        "**Organisations**",
    ],
)
def test_the_admin_guide_names_what_an_administrator_has_to_decide(topic: str) -> None:
    assert topic in (ROOT / "docs" / "guide" / "admin-guide.md").read_text(encoding="utf-8")
