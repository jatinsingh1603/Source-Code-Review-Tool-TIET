"""A diff scan: it says what the change did, and it never stands for the project (#272, #240)."""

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
        # Both files are read; what the base has too is listed apart from what the change did.
        assert done["files"] == 2
        assert _paths(client, scan_id=done["id"]) == {"one.py", "two.py"}
        assert _paths(client, scan_id=done["id"], change="introduced") == {"two.py"}
        assert _paths(client, scan_id=done["id"], change="existing") == {"one.py"}
        assert _paths(client, scan_id=done["id"], view="change") == {"two.py"}
        assert _paths(client, scan_id=done["id"], baseline_state="fixed") == set()
        assert _paths(client, scan_id=done["id"], baseline_state="new") == {"two.py"}
        assert _paths(client, scan_id=done["id"], baseline_state="unchanged") == {"one.py"}
        assert done["change"]["introduced"] == 1 and done["change"]["existing"] == 1
        said = client.get(f"{API}/scans/{done['id']}/suppressions").json()["change"]
        assert "this change introduced one finding" in said["summary"]
        assert (said["base"] == "main") is (base["ref"] == "main")
        # The files of the base are needed while the scan runs, and no longer.
        assert not list((tmp_path / "data" / "scans").glob("*/base"))
    log = client.get(f"{API}/scans/{since_ref['id']}/log").text
    assert "1 file added or changed since main" in log
    assert client.get(f"{API}/scans/{full['id']}/suppressions").json()["change"] is None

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
    assert (done["status"], done["files"]) == ("completed", 2)
    assert _paths(client, scan_id=done["id"], change="existing") == {"same.py"}
    assert _paths(client, scan_id=done["id"], view="change") == {"one.py"}
    # Nothing changed since the last full scan of these files: a diff of nothing is still one.
    upload(project, {"one.py": _flaw("one"), "same.py": _flaw("same")})
    nothing = _run(client, project, mode="diff")
    assert (nothing["status"], nothing["change"]["existing"]) == ("completed", 2)
    assert _paths(client, scan_id=nothing["id"], view="change") == set()


HELPER = "import shlex\n\n\ndef clean(value):\n    return shlex.quote(value)\n"
ROUTE = """import os

from flask import Flask, request

from helper import clean

app = Flask(__name__)


@app.route("/ping")
def ping():
    os.system("ping -c 1 " + clean(request.args.get("host")))
    return "ok"
"""
WHY = "Reviewed <b>with</b> the platform team"
RULES = (
    "suppressions:\n  - rule: '*'\n    path: '{path}'\n    justification: " + WHY + "\n"
    "    approved_by: Platform security\n    expires: 2999-01-31\n"
)


def test_a_change_is_seen_where_it_does_harm_and_cannot_suppress_it(
    client: TestClient, tmp_path: Path
) -> None:
    root = tmp_path / "bank"
    (root / ".codekavach").mkdir(parents=True)
    git(root, "init", "-q", "-b", "main")
    (root / "helper.py").write_text(HELPER, encoding="utf-8")
    (root / "route.py").write_text(ROUTE, encoding="utf-8")
    (root / "old.py").write_text(_flaw("old"), encoding="utf-8")
    rules = root / ".codekavach" / "suppressions.yaml"
    rules.write_text(RULES.replace("{path}", "old.py"), encoding="utf-8")
    git(root, "add", "-f", ".")
    git(root, "commit", "-q", "-m", "one")
    project = _project(client, {"type": "path", "path": str(root)})

    # The change removes the check in one file; the flaw is in the other one. And it wants every
    # finding suppressed.
    (root / "helper.py").write_text(HELPER.replace("shlex.quote(value)", "value"), "utf-8")
    rules.write_text(RULES.replace("{path}", "**"), encoding="utf-8")
    # It would rather not have the file scanned at all, either.
    (root / "codekavach.toml").write_text("[scan]\nexclude = ['route.py']\n", encoding="utf-8")
    done = _run(client, project, mode="diff", diff_ref="main")
    assert done["status"] == "completed", done
    assert _paths(client, scan_id=done["id"], change="exposed") == {"route.py"}
    items = client.get(f"{API}/findings", params={"scan_id": done["id"]}).json()["items"]
    state = {item["path"]: (item["status"], item["decision"]) for item in items}
    assert state["route.py"] == ("open", "proposed")
    said = client.get(f"{API}/scans/{done['id']}/suppressions").json()
    assert any("This change tries to suppress" in line for line in said["summary"])
    entry = next(item for item in said["items"] if item["location"].startswith("route.py"))
    assert (entry["why"], entry["who"], entry["until"]) == (WHY, "Platform security", "2999-01-31")
    assert not entry["in_effect"] and entry["reason"]
    route = next(item["id"] for item in items if item["path"] == "route.py")
    detail = client.get(f"{API}/findings/{route}").json()
    assert detail["change_label"].startswith("Exposed by this change")
    assert detail["suppression"]["why"] == WHY
    assert any("settings of the base" in str(notice) for notice in done["notices"])
    (root / "codekavach.toml").unlink()

    # In a scan of the project itself the file is the client's own decision.
    full = _run(client, project)
    assert full["status"] == "completed"
    every = client.get(f"{API}/findings", params={"scan_id": full["id"]}).json()["items"]
    assert every and {item["status"] for item in every} == {"suppressed"}
    listed = client.get(f"{API}/findings", params={"scan_id": full["id"], "view": "suppressed"})
    assert listed.json()["total"] == len(every)
    trend = client.get(f"{API}/trends", params={"project_id": project}).json()["scans"]
    assert trend[-1]["open_total"] == 0
