"""The Pages workflow deploys the dashboard and the documentation site together (E41-01)."""

import re
from pathlib import Path

from tests.support.workflows import action_refs, load_workflow

REPO_ROOT = Path(__file__).resolve().parents[3]
PAGES = REPO_ROOT / ".github" / "workflows" / "pages.yml"
CI = REPO_ROOT / ".github" / "workflows" / "ci.yml"
SITE = "https://jatinsingh1603.github.io/Source-Code-Review-Tool-TIET/docs/"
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
    # Only the job that publishes may write; the build runs npm and Python packages.
    assert "permissions" not in workflow["jobs"]["build"]
    assert workflow["jobs"]["deploy"]["permissions"] == {"pages": "write", "id-token": "write"}
    text = PAGES.read_text(encoding="utf-8")
    assert "pull_request_target" not in text
    assert "secrets." not in text


def test_documentation_changes_trigger_a_deploy() -> None:
    paths = load_workflow(PAGES)["on"]["push"]["paths"]
    for path in ("docs/**", "mkdocs.yml", "tools/docs/**", "src/**", "ui/**"):
        assert path in paths


def test_the_site_is_built_strictly_into_the_docs_sub_path_and_scanned() -> None:
    steps = load_workflow(PAGES)["jobs"]["build"]["steps"]
    runs = "\n".join(str(step.get("run", "")) for step in steps)
    assert "uv run mkdocs build --strict --site-dir ui/dist/docs" in runs
    assert "uv run python tools/docs/assets.py ui/dist/docs" in runs
    names = [step.get("run", step.get("uses", "")) for step in steps]
    build_ui = next(i for i, name in enumerate(names) if "npm run build" in str(name))
    build_docs = next(i for i, name in enumerate(names) if "mkdocs build" in str(name))
    upload = next(i for i, name in enumerate(names) if "upload-pages-artifact" in str(name))
    assert build_ui < build_docs < upload  # vite empties dist/, so the docs go in after it
    config = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    assert f"site_url: {SITE}" in config


def test_pull_requests_build_the_site_in_ci() -> None:
    jobs = load_workflow(CI)["jobs"]
    runs = [step.get("run") for step in jobs["docs"]["steps"]]
    assert "uv sync --locked --all-extras --group docs" in runs
    assert "make docs" in runs
    assert "docs" in jobs["ci-ok"]["needs"]
