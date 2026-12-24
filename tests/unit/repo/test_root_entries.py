"""The repository root holds only what belongs there: a new tracked entry is a deliberate choice."""

import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

FILES = {
    ".dockerignore", ".editorconfig", ".env.example", ".gitattributes", ".gitignore",
    ".importlinter", ".pre-commit-config.yaml", ".pre-commit-hooks.yaml", ".python-version",
    ".secrets.baseline", ".taplo.toml", "AGENTS.md", "CHANGELOG.md", "CONTRIBUTING.md", "LICENSE",
    "Makefile", "NOTICE.md", "README.md", "REFERENCE.md", "RESOURCE.md", "SECURITY.md",
    "docker-compose.yml", "hatch_build.py", "mkdocs.yml", "pyproject.toml", "setup.ps1",
    "setup.sh", "uv.lock",
}  # fmt: skip
DIRECTORIES = {
    ".devcontainer", ".github", ".vscode", "action", "changelog.d", "data", "deploy", "docs",
    "extensions", "fixtures", "rules", "src", "tests", "tools", "ui",
}  # fmt: skip


def test_the_repository_root_holds_only_known_entries() -> None:
    if not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    listed = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607
        cwd=REPO_ROOT, check=True, capture_output=True, text=True,
    ).stdout.split("\0")  # fmt: skip
    roots = {path.split("/", 1)[0] for path in listed if path}
    unknown = sorted(roots - FILES - DIRECTORIES)
    assert not unknown, f"move or delete these, or add them here on purpose: {unknown}"
