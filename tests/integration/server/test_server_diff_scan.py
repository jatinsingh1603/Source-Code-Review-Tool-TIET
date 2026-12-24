"""A diff scan: only what changed is scanned, and it never stands for the project (#272)."""

import io
import zipfile
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from tests.integration.server.test_server_git_revision import API, FLAW, client, git

__all__ = ["client"]


def _run(client: TestClient, project: str, **body: Any) -> dict[str, Any]:
    started = client.post(f"{API}/projects/{project}/scans",
                          json={"provider": "mock", "send": False, **body})  # fmt: skip
    assert started.status_code == 201, started.text
    scan_id = started.json()["id"]
    client.app.state.server.runner.wait(scan_id, timeout=240)  # type: ignore[attr-defined]
    done: dict[str, Any] = client.get(f"{API}/scans/{scan_id}").json()
    return done


def _refused(client: TestClient, project: str, **body: Any) -> tuple[int, str]:
    response = client.post(f"{API}/projects/{project}/scans", json={"provider": "mock", **body})
    return response.status_code, response.json()["error"]["code"]


def _paths(client: TestClient, **query: str) -> set[str]:
    page = client.get(f"{API}/findings", params=query).json()
    return {item["path"] for item in page["items"]}


def _flaw(name: str) -> str:
    return FLAW.replace("{n}", name)


def _project(client: TestClient, source: dict[str, str]) -> str:
    created = client.post(f"{API}/projects", json={"name": "Bank", "source": source})
    assert created.status_code == 201, created.text
    return str(created.json()["id"])


def test_a_diff_scan_covers_what_changed_and_the_project_keeps_its_full_scan(
    client: TestClient, tmp_path: Path
) -> None:
    root = tmp_path / "bank"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "one.py").write_text(_flaw("one"), encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "one")
    project = _project(client, {"type": "path", "path": str(root)})
    assert _refused(client, project, mode="diff") == (409, "no_full_scan")
    assert _refused(client, project, diff_ref="main") == (400, "diff_mode_required")
    assert _refused(client, project, mode="diff", diff_ref="--upload-pack=x") == (
        400, "diff_ref_invalid")  # fmt: skip
    full = _run(client, project)
    assert (full["status"], full["mode"], full["diff"]) == ("completed", "full", None)

    (root / "two.py").write_text(_flaw("two"), encoding="utf-8")
    since_scan = _run(client, project, mode="diff")
    since_ref = _run(client, project, mode="diff", diff_ref="main")
    for done, base in (
        (since_scan, {"scan_id": full["id"], "ref": None}),
        (since_ref, {"scan_id": None, "ref": "main"}),
    ):
        assert (done["status"], done["mode"], done["diff"]) == ("completed", "diff", base)
        assert done["files"] == 1
        assert _paths(client, scan_id=done["id"]) == {"two.py"}
        # The finding of the other file is not called fixed: nobody looked.
        assert _paths(client, scan_id=done["id"], baseline_state="fixed") == set()
        assert _paths(client, scan_id=done["id"], baseline_state="new") == {"two.py"}
    log = client.get(f"{API}/scans/{since_ref['id']}/log").text
    assert "1 file added or changed since main" in log

    # The project is still what the full scan found.
    assert _paths(client) == {"one.py"}
    stats = client.get(f"{API}/stats", params={"project_id": project}).json()
    assert stats["scope"]["scan_ids"] == [full["id"]]
    trend = client.get(f"{API}/trends", params={"project_id": project}).json()["scans"]
    assert [point["scan_id"] for point in trend] == [full["id"]]
    against = client.get(f"{API}/scans/{full['id']}/findings", params={"baseline": since_ref["id"]})
    assert against.json()["error"]["code"] == "baseline_partial"
    delta = client.get(f"{API}/scans/{since_ref['id']}/delta", params={"baseline": full["id"]})
    assert delta.json()["error"]["code"] == "scan_partial"

    gone = _run(client, project, mode="diff", diff_ref="no-such-branch")
    assert gone["status"] == "failed"
    assert "no-such-branch" in gone["error"]


def test_an_upload_is_compared_with_the_last_full_scan(client: TestClient) -> None:
    def upload(project: str, files: dict[str, str]) -> None:
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            for name, text in files.items():
                archive.writestr(name, text)
        sent = client.post(f"{API}/projects/{project}/upload",
                           files={"file": ("app.zip", packed.getvalue())})  # fmt: skip
        assert sent.status_code < 300, sent.text

    project = _project(client, {"type": "upload"})
    upload(project, {"one.py": _flaw("one"), "same.py": _flaw("same")})
    assert _run(client, project)["status"] == "completed"
    assert _refused(client, project, mode="diff", diff_ref="main") == (400, "diff_ref_unavailable")
    upload(project, {"one.py": _flaw("changed"), "same.py": _flaw("same")})
    done = _run(client, project, mode="diff")
    assert (done["status"], done["files"]) == ("completed", 1)
    assert _paths(client, scan_id=done["id"]) == {"one.py"}
    # Nothing changed since the last full scan of these files: a diff of nothing is still one.
    upload(project, {"one.py": _flaw("one"), "same.py": _flaw("same")})
    nothing = _run(client, project, mode="diff")
    assert (nothing["status"], nothing["files"], nothing["findings_total"]) == ("completed", 0, 0)
