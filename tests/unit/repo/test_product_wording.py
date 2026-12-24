"""What a client receives reads as a product, not as a demonstration (#292)."""

import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
WORDS = re.compile(
    r"(?<![a-z])demos?(?![a-z])|(?<![a-z])presenter|\bon stage\b|talking points|rehears(?:e|al)\b"
    r"|guest from|head of department",
    re.IGNORECASE,
)
# Not addressed to a client, each with the reason.
NOT_DELIVERED_COPY = {
    "tests/": "test data and test names",
    "docs/PLAN.md": "the dated project plan; its first milestone was called Demo 1",
    "docs/status/": "dated status notes of the project",
    "docs/research/INSIGHTS.md": "a survey that classifies other people's data sets",
    "RESOURCE.md": "names and descriptions of other people's projects",
    "tools/project/board.json": "a copy of the project board",
    "src/codekavach/privacy/detect/data/term_baseline.tsv": "word frequencies",
    "docs/assets/javascripts/vendor/": "third-party code",
    "src/codekavach/server/static/swagger-ui/": "third-party code",
    "ui/design/codekavach-dashboard.html": "the approved design prototype, kept as it was made",
}
# The fragment that names the earlier command; a release moves its text into the changelog.
_RENAMED = "changelog.d/292.changed.md"
if not (REPO_ROOT / _RENAMED).exists():
    _RENAMED = "CHANGELOG.md"
# A phrase that may stand in one file, with the reason.
ALLOWED = {
    # The earlier names stay usable; the changelog and the code that maps them have to say them.
    "src/codekavach/cli/app.py": r'\{"demo": "selftest"\}',
    "src/codekavach/config/profiles.py": r'\{"demo": "offline"\}',
    _RENAMED: r'`(?:codekavach )?demo`|"demo"',
    "docs/adr/0008-cli-conventions.md": r"`demo` until 2026-12",
    # The name of a milestone in a dated record, or as an argument.
    "docs/adr/0004-changelog-and-versioning.md": r"M1 Privacy layer MVP \+ Demo 1",
    "docs/adr/0009-domain-model-conventions.md": r"Demo 1 needs an impact narrative",
    "docs/process/sprint-cadence.md": r"M1 Privacy layer MVP \+ Demo 1",
    "tools/status_report.py": r"M1 Privacy layer MVP \+ Demo 1",
    # The word this check looks for.
    "ui/tests/product-copy.test.tsx": (
        r"/demo/i|/presenter/i|/\\bon stage\\b/i|addresses a presenter"
    ),
}


def _tracked() -> list[str]:
    if not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    listed = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607
        cwd=REPO_ROOT, check=True, capture_output=True, text=True,
    ).stdout.split("\0")  # fmt: skip
    return [name for name in listed if name and not name.startswith(tuple(NOT_DELIVERED_COPY))]


def _offences(name: str, text: str) -> list[str]:
    if name in ALLOWED:
        text = re.sub(ALLOWED[name], "", text)
    return [line.strip()[:120] for line in text.splitlines() if WORDS.search(line)]


def test_nothing_a_client_receives_is_worded_as_a_demonstration() -> None:
    found: dict[str, list[str]] = {}
    for name in _tracked():
        path = REPO_ROOT / name
        if WORDS.search(name):
            found[name] = ["(the file name)"]
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if lines := _offences(name, text):
            found[name] = lines
    assert found == {}


def test_the_check_finds_the_wording_and_the_allowances_are_all_needed() -> None:
    for line in (
        "Try the demo",
        "run_demo(x)",
        "scripts/demo-cli.sh",
        "Demo 1",
        "What to show on stage",
    ):
        assert _offences("README.md", line), line
    for line in ("demote the user", "a demonstrated impact", "turtledemo"):
        assert not _offences("README.md", line), line
    for name, phrase in ALLOWED.items():
        assert re.search(phrase, (REPO_ROOT / name).read_text(encoding="utf-8")), name
    for name in NOT_DELIVERED_COPY:
        assert (REPO_ROOT / name).exists(), name
