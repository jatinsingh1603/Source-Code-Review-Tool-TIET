"""What a pushed tag may publish, and after which checks (#287, #290)."""

import re
from pathlib import Path
from typing import Any

import pytest

from tests.support.workflows import action_refs, load_workflow

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
PUBLISHING = {"release.yml": "publish", "images.yml": "image"}
APPROVED = {"release.yml": "publish", "images.yml": "gate"}


def _workflow(name: str) -> dict[str, Any]:
    return load_workflow(WORKFLOWS / name)


def _runs(job: dict[str, Any]) -> list[str]:
    return [step.get("run", "") for step in job["steps"]]


def _index(job: dict[str, Any], text: str) -> int:
    (found,) = (
        i for i, s in enumerate(job["steps"]) if text in s.get("run", "") + s.get("uses", "")
    )
    return found


def _before(workflow: dict[str, Any], job: str) -> set[str]:
    needs = workflow["jobs"][job].get("needs", [])
    direct = {needs} if isinstance(needs, str) else set(needs)
    return direct.union(*(_before(workflow, name) for name in direct))


@pytest.mark.parametrize("name", sorted(PUBLISHING))
def test_only_a_tag_or_a_person_starts_it_and_every_action_is_pinned(name: str) -> None:
    workflow = _workflow(name)
    assert set(workflow["on"]) == {"push", "workflow_dispatch"}
    assert workflow["on"]["push"] == {"tags": ["v*"]}
    assert all(PINNED.match(ref) for ref in action_refs(workflow))
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    assert set(re.findall(r"secrets\.(\w+)", text)) <= {"GITHUB_TOKEN"}


@pytest.mark.parametrize("name", sorted(PUBLISHING))
def test_only_the_publishing_job_may_write(name: str) -> None:
    workflow = _workflow(name)
    assert workflow["permissions"] == {"contents": "read"}
    for job, body in workflow["jobs"].items():
        writes = {k for k, v in body.get("permissions", {}).items() if v == "write"}
        assert bool(writes) == (job == PUBLISHING[name]), job
        for step in body["steps"]:
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False


@pytest.mark.parametrize("name", sorted(PUBLISHING))
def test_a_tag_is_checked_before_anything_is_built_or_published(name: str) -> None:
    workflow = _workflow(name)
    publishing = PUBLISHING[name]
    before = _before(workflow, publishing)
    ready = [
        j for j in before if any("release_gate.py check" in r for r in _runs(workflow["jobs"][j]))
    ]
    assert len(ready) == 1
    job = workflow["jobs"][ready[0]]
    # Everything that ran before it is the checkout, with the history the sign-off is held against.
    assert _index(job, "release_gate.py check") == 1
    assert job["steps"][0]["with"]["fetch-depth"] == 0
    # It is skipped for a run by hand only: that makes a draft, or images that are no release.
    condition = job["steps"][1].get("if", job.get("if"))
    assert condition == "${{ github.event_name == 'push' }}"


@pytest.mark.parametrize("name", sorted(APPROVED))
def test_somebody_approves_it_with_the_checklist_and_ci_is_green(name: str) -> None:
    workflow = _workflow(name)
    job = workflow["jobs"][APPROVED[name]]
    assert APPROVED[name] in {PUBLISHING[name]} | _before(workflow, PUBLISHING[name])
    assert job["environment"]["name"] == "release"
    assert job["environment"]["url"].endswith("docs/security/release-signoff.md")
    assert job["permissions"]["checks"] == "read"
    run = _runs(job)[_index(job, "release_gate.py ci")]
    assert "check_name=ci-ok" in run
    assert "ci-ok" in _workflow("ci.yml")["jobs"]


def test_the_release_is_built_twice_tried_and_checked_before_it_is_published() -> None:
    workflow = _workflow("release.yml")
    jobs = workflow["jobs"]
    assert set(jobs) == {"build", "verify", "publish"}
    assert set(jobs["publish"]["needs"]) == {"build", "verify"}
    built = _index(jobs["build"], "make release-artefacts")
    assert built < _index(jobs["build"], "upload-artifact")
    again = jobs["verify"]
    assert _index(again, "tools.release.build compare") < _index(again, "tools.release.tryout")
    versions = re.findall(r"tryout \S+ --python (\S+)", "\n".join(_runs(again)))
    assert versions == ["3.12", "3.13"]
    publish = jobs["publish"]
    order = ["release_gate.py ci", "sha256sum --check", "actions/attest@", "gh release create"]
    places = [_index(publish, text) for text in order]
    assert places == sorted(places)


def test_the_notes_come_from_the_changelog_and_a_manual_run_makes_a_draft() -> None:
    jobs = _workflow("release.yml")["jobs"]
    notes = jobs["build"]["steps"][_index(jobs["build"], "release_gate.py notes")]
    assert notes["if"] == "${{ github.event_name == 'push' }}"
    (create,) = (run for run in _runs(jobs["publish"]) if "gh release create" in run)
    assert "--notes-file build/notes.md" in create
    pushed, _, manual = create.partition("else")
    assert "--verify-tag" in pushed
    assert "--draft" in manual
    assert "--draft" not in pushed


def test_nothing_of_another_run_enters_a_release() -> None:
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "actions/cache" not in text
    assert "npx --yes" not in text
    steps = [s for job in _workflow("release.yml")["jobs"].values() for s in job["steps"]]
    uv = [s for s in steps if s.get("uses", "").startswith("astral-sh/setup-uv@")]
    node = [s for s in steps if s.get("uses", "").startswith("actions/setup-node@")]
    assert uv and all(s["with"]["enable-cache"] is False for s in uv)
    assert node and all(s["with"]["package-manager-cache"] is False for s in node)


def test_a_maintainer_can_do_the_same_without_the_workflow() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    for target in ("release-prepare", "release-check", "release-artefacts", "release-dry-run"):
        assert re.search(rf"^{target}:.*## ", makefile, re.MULTILINE), target
    assert "release-dry-run: release-artefacts" in makefile
    # The licences are read from the installed packages, so every extra must be installed first.
    assert "release-artefacts: release-environment " in makefile
    assert "release-check: release-environment " in makefile
