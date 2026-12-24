"""SARIF logs of the client's own scanners become findings of the next scan (ADR-0027)."""

import io
import json
import zipfile
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from tests.integration.server.test_server_diff_scan import _paths, _project, _refused, _run
from tests.integration.server.test_server_git_revision import API, client

__all__ = ["client"]

SOURCE = "def total(items):\n    return sum(items)\n"


def _log(*uris: str, driver: str = "Semgrep OSS", line: int = 2) -> bytes:
    results = [
        {
            "ruleId": "acme.rule",
            "level": "error",
            "message": {"text": "Totals are not checked."},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": line},
                    }
                }
            ],
        }
        for uri in uris
    ]
    run = {"tool": {"driver": {"name": driver}}, "results": results}
    return json.dumps({"version": "2.1.0", "runs": [run]}).encode()


def _send(client: TestClient, project: str, data: bytes, **form: str) -> Any:
    return client.post(
        f"{API}/projects/{project}/sarif", files={"file": ("x.sarif", data)}, data=form
    )


def _uploaded_project(client: TestClient) -> str:
    project = _project(client, {"type": "upload"})
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as archive:
        archive.writestr("app/totals.py", SOURCE)
        archive.writestr("README.md", "Totals.\n")
    sent = client.post(f"{API}/projects/{project}/upload",
                       files={"file": ("app.zip", packed.getvalue())})  # fmt: skip
    assert sent.status_code < 300, sent.text
    return project


def test_the_results_of_an_uploaded_log_are_findings_until_it_is_removed(
    client: TestClient,
) -> None:
    project = _uploaded_project(client)
    kept = _send(client, project, _log("app/totals.py", "app/gone.py"))
    assert kept.status_code == 201, kept.text
    assert (kept.json()["tool"], kept.json()["results"]) == ("semgrep-oss", 2)
    other = _send(client, project, _log("app/totals.py", line=1), tool="Sonar")
    assert other.json()["tool"] == "sonar"

    done = _run(client, project)
    assert done["status"] == "completed", done["error"]
    found = client.get(f"{API}/scans/{done['id']}/findings").json()
    engines = {e["engine"] for item in found for e in item["engines"]}
    assert engines == {"external-sarif.semgrep-oss", "external-sarif.sonar"}
    assert {item["path"] for item in found} == {"app/totals.py"}
    log = client.get(f"{API}/scans/{done['id']}/log").text
    assert "semgrep-oss (2 results, uploaded" in log
    assert "left out 1 result(s) about files or lines this source does not have" in log

    for tool in ("sonar", "semgrep-oss"):
        assert client.delete(f"{API}/projects/{project}/sarif/{tool}").status_code == 200
    assert client.delete(f"{API}/projects/{project}/sarif/sonar").status_code == 404
    again = _run(client, project)
    assert _paths(client, scan_id=again["id"]) == set()
    assert _refused(client, "prj_unknown")[0] == 404


def test_a_new_log_replaces_the_old_one_of_its_tool(client: TestClient) -> None:
    project = _uploaded_project(client)
    _send(client, project, _log("app/totals.py"))
    _send(client, project, _log("app/totals.py", "app/totals.py", "app/totals.py"))
    [entry] = client.get(f"{API}/projects/{project}/sarif").json()
    assert (entry["tool"], entry["results"], entry["uploaded_by"]) == ("semgrep-oss", 3, "admin")


@pytest.mark.parametrize(
    ("data", "form", "code"),
    [
        (b"not json", {}, "sarif_invalid"),
        (b'{"version": "2.1.0"}', {}, "sarif_invalid"),
        (b'{"version": "2.1.0", "runs": [{"results": 3}]}', {}, "sarif_invalid"),
        (_log("../secret.py"), {}, "sarif_outside_source"),
        (_log("file:///home/runner/work/app/a.py"), {}, "sarif_outside_source"),
        (_log("a.py"), {"tool": "my scanner"}, "sarif_tool_invalid"),
        (_log("a.py", driver="!!"), {}, "sarif_tool_invalid"),
        (_log("a.py", driver="CodeQL"), {}, "sarif_tool_restricted"),
        (_log("a.py", driver="CodeQL"), {"tool": "other"}, "sarif_tool_restricted"),
    ],
)
def test_a_log_that_cannot_be_used_is_refused_at_once(
    client: TestClient, data: bytes, form: dict[str, str], code: str
) -> None:
    project = _project(client, {"type": "upload"})
    answer = _send(client, project, data, **form)
    assert answer.status_code == 400
    assert answer.json()["error"]["code"] == code
    assert client.get(f"{API}/projects/{project}/sarif").json() == []
