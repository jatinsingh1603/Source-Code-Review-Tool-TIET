"""The auditor guide to privacy policy (E25-03): every example on the page runs as shown.

``docs/guide/privacy-policy.md`` is read by people who approve the tool, so its examples are
evidence, not illustration. The ``<!-- user-file -->`` and ``<!-- policy-file -->`` blocks build a
project; each ``<!-- explain -->`` console block is run in it and must print exactly the lines
shown.
"""

import shlex
from pathlib import Path

import pytest

from codekavach.config.paths import user_config_file
from tests.support.cli import run_cli
from tests.support.doc_blocks import Block, extract_blocks

ROOT = Path(__file__).resolve().parents[4]
PAGE = ROOT / "docs" / "guide" / "privacy-policy.md"
FILES = ("src/payments/ledger.py", "src/web/views.py", "keys/signing.py")


def blocks(marker: str) -> list[Block]:
    text = PAGE.read_text(encoding="utf-8")
    return [block for block in extract_blocks(text, PAGE.name) if block.marker == marker]


@pytest.fixture
def project(tmp_path: Path) -> tuple[Path, Path]:
    """The example repository with the page's policy file, and a home with its user file."""
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    for name in FILES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("value = 1\n", encoding="utf-8")
    (policy,) = blocks("policy-file")
    (root / "codekavach.policy.toml").write_text(policy.text, encoding="utf-8")
    home = tmp_path / "home"
    (user,) = blocks("user-file")
    config = user_config_file({"CODEKAVACH_HOME": str(home)})
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(user.text, encoding="utf-8")
    return root, home


def test_the_page_has_runnable_examples() -> None:
    assert len(blocks("explain")) >= 4
    assert len(blocks("policy-file")) == 1
    assert len(blocks("user-file")) == 1


@pytest.mark.parametrize("block", blocks("explain"), ids=lambda block: block.id)
def test_each_explain_example_prints_what_the_page_shows(
    block: Block, project: tuple[Path, Path]
) -> None:
    root, home = project
    command, *expected = block.text.rstrip("\n").splitlines()
    assert command.startswith("$ codekavach ")
    result = run_cli(shlex.split(command)[2:], cwd=root, home=home)
    assert result.exit_code == 0, result.stderr
    assert [line.rstrip() for line in result.stdout.rstrip("\n").splitlines()] == expected


def test_the_page_states_its_limits() -> None:
    text = PAGE.read_text(encoding="utf-8")
    assert "## What the layer cannot hide" in text
    assert "does not keep a client's business logic inside the client environment" in text
    for phrase in ("technology stack", "timing and volume", "nobody marked sensitive"):
        assert phrase in text


def test_the_page_is_linked_from_the_guide_index() -> None:
    index = (ROOT / "docs" / "guide" / "index.md").read_text(encoding="utf-8")
    assert "privacy-policy.md" in index
