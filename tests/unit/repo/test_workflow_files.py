"""The workflows this repository keeps, and no reference to one it does not have."""

import re
import subprocess
from pathlib import Path

import pytest

from tests.support.workflows import load_workflow

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
_REFERENCE = re.compile(r"\.github/workflows/([\w-]+\.ya?ml)")
# Workflows of the sample applications and of a client's repository, not of this one.
_ELSEWHERE = ("fixtures/", "docs/samples/", "tests/", "changelog.d/", "CHANGELOG.md", "ui/")
_CLIENT_FILE = {"codekavach.yml"}


def test_only_the_workflows_in_use_exist() -> None:
    names = {path.name for path in WORKFLOWS.iterdir()}
    assert names == {"ci.yml", "images.yml", "nightly.yml", "pages.yml", "release.yml"}


def test_no_workflow_reviews_this_repository_or_runs_on_a_schedule() -> None:
    for path in WORKFLOWS.glob("*.yml"):
        workflow = load_workflow(path)
        assert "schedule" not in workflow["on"], path.name
        steps = [step for job in workflow["jobs"].values() for step in job.get("steps", [])]
        assert not any(step.get("uses", "").startswith("./action") for step in steps), path.name


def test_every_workflow_named_in_a_tracked_file_exists() -> None:
    if not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    found = subprocess.run(
        ["git", "grep", "-IoE", _REFERENCE.pattern.replace(r"[\w-]", "[A-Za-z0-9_-]")],  # noqa: S607
        cwd=REPO_ROOT, check=True, capture_output=True, text=True,
    ).stdout.splitlines()  # fmt: skip
    missing = []
    for line in found:
        path, _, reference = line.partition(":")
        match = _REFERENCE.search(reference)
        if path.startswith(_ELSEWHERE) or match is None or match[1] in _CLIENT_FILE:
            continue
        if not (WORKFLOWS / match[1]).is_file():
            missing.append(line)
    assert not missing, missing


@pytest.mark.parametrize("name", ["release.yml", "images.yml"])
def test_a_tag_publishes_only_the_version_it_names(name: str) -> None:
    (job,) = load_workflow(WORKFLOWS / name)["jobs"].values()
    runs = [step.get("run", "") for step in job["steps"]]
    (check,) = (i for i, run in enumerate(runs) if "release_gate.py version" in run)
    assert job["steps"][check]["if"] == "${{ github.event_name == 'push' }}"
    assert check < min(i for i, step in enumerate(job["steps"]) if "setup-" in step.get("uses", ""))
