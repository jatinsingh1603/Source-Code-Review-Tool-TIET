"""The Pages workflow publishes the documentation site of a release, and nothing else (E41-01)."""

import re
from pathlib import Path

from tests.support.workflows import action_refs, load_workflow

REPO_ROOT = Path(__file__).resolve().parents[3]
PAGES = REPO_ROOT / ".github" / "workflows" / "pages.yml"
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"
SITE = "https://jatinsingh1603.github.io/Source-Code-Review-Tool-TIET/"
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def test_every_action_is_pinned_with_a_version_comment() -> None:
    refs = action_refs(load_workflow(PAGES))
    assert refs
    assert all(PINNED.match(ref) for ref in refs), refs
    for line in PAGES.read_text(encoding="utf-8").splitlines():
        if "uses:" in line:
            assert re.search(r"@[0-9a-f]{40} # v\d+\.\d+\.\d+$", line), line


def test_permissions_are_only_what_a_pages_deploy_needs() -> None:
    workflow = load_workflow(PAGES)
    assert workflow["permissions"] == {"contents": "read"}
    # Only the job that publishes may write; the build runs Python packages.
    assert "permissions" not in workflow["jobs"]["build"]
    assert workflow["jobs"]["deploy"]["permissions"] == {"pages": "write", "id-token": "write"}
    text = PAGES.read_text(encoding="utf-8")
    assert "pull_request_target" not in text
    assert "secrets." not in text


def test_it_runs_by_hand_only() -> None:
    assert set(load_workflow(PAGES)["on"]) == {"workflow_dispatch"}


def test_no_dashboard_with_sample_data_is_published() -> None:
    text = PAGES.read_text(encoding="utf-8")
    for word in ("VITE_MOCK", "VITE_GOOGLE_CLIENT_ID", "npm run"):
        assert word not in text
    for name in ("README.md", "ui/README.md", "docs/guide/deploy.md"):
        assert "github.io" not in (REPO_ROOT / name).read_text(encoding="utf-8"), name


def test_the_site_is_built_strictly_and_scanned_before_it_is_published() -> None:
    steps = load_workflow(PAGES)["jobs"]["build"]["steps"]
    names = [str(step.get("run", step.get("uses", ""))) for step in steps]
    build = next(i for i, name in enumerate(names) if "mkdocs build --strict" in name)
    assert "uv run python tools/docs/assets.py site" in names[build]
    upload = next(i for i, name in enumerate(names) if "upload-pages-artifact" in name)
    assert build < upload
    assert steps[upload]["with"]["path"] == "site"
    config = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    assert f"site_url: {SITE}\n" in config


def test_pull_requests_build_the_site_in_ci() -> None:
    jobs = load_workflow(CI)["jobs"]
    runs = [step.get("run") for step in jobs["docs"]["steps"]]
    assert "uv sync --locked --all-extras --group docs" in runs
    assert "make docs" in runs
    assert "docs" in jobs["ci-ok"]["needs"]
