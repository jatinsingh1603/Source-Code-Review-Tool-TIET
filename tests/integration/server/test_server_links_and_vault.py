"""Signed one-time report links, bulk triage, vault rotation and destruction over the REST API."""

import base64
import io
import json
import os
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.core.store.admin import ANSWERS_DIR
from codekavach.privacy.vault.change import in_use
from codekavach.privacy.vault.salt import vault_path
from codekavach.report.render.pdf import check_prerequisites
from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import ScanRow
from codekavach.server.results import ScanPaths
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"


@pytest.fixture(scope="module")
def ready(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[tuple[TestClient, dict[str, str], str]]:
    config = ServerConfig(
        data_dir=tmp_path_factory.mktemp("links"), ui_dir=None, workers=1,
        admin_password=ADMIN_PASSWORD, force_password_change=False, login_attempts_per_minute=1000,
        seed=True,
    )  # fmt: skip
    app = create_app(config)
    with TestClient(app) as client:
        login = client.post(
            f"{API}/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
        )
        admin = {"Authorization": f"Bearer {login.json()['token']}"}
        projects = client.get(f"{API}/projects", headers=admin).json()
        sample = next(item for item in projects if item["source"]["type"] == "sample")
        created = client.post(
            f"{API}/projects/{sample['id']}/scans",
            json={"privacy_level": "L3", "provider": "mock", "send": True},
            headers=admin,
        )
        scan_id = created.json()["id"]
        app.state.server.runner.wait(scan_id, timeout=300)
        deadline = time.time() + 60
        while time.time() < deadline:
            if client.get(f"{API}/scans/{scan_id}", headers=admin).json()["status"] in {
                "completed",
                "failed",
                "cancelled",
            }:
                break
            time.sleep(0.2)
        yield client, admin, scan_id


def small_scan(client: TestClient, admin: dict[str, str], level: str) -> str:
    """The id of a finished scan of one small file, for a test that uses the scan up."""
    body = {"name": "Small", "source": {"type": "upload"}}
    project = client.post(f"{API}/projects", json=body, headers=admin).json()["id"]
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("small/app.py", "import os\n\n\nos.system(input())\n")
    files_sent = {"file": ("small.zip", archive.getvalue(), "application/zip")}
    client.post(f"{API}/projects/{project}/upload", files=files_sent, headers=admin)
    created = client.post(
        f"{API}/projects/{project}/scans",
        json={"privacy_level": level, "provider": "mock", "send": True},
        headers=admin,
    )
    scan_id: str = created.json()["id"]
    client.app.state.server.runner.wait(scan_id, timeout=100)  # type: ignore[attr-defined]
    return scan_id


def test_a_signed_link_works_once_and_refuses_tampering(
    ready: tuple[TestClient, dict[str, str], str],
) -> None:
    client, admin, scan_id = ready
    link = client.post(f"{API}/scans/{scan_id}/reports/json/link", headers=admin)
    assert link.status_code == 200, link.text
    body: dict[str, Any] = link.json()
    url = body["url"]
    tampered = url[:-1] + ("0" if url[-1] != "0" else "1")
    assert client.get(tampered).status_code == 404
    expired = url.replace(f"exp={body['expires_at']}", "exp=1000")
    assert client.get(expired).status_code == 404
    first = client.get(url)  # no token: the signature is the permission
    assert first.status_code == 200 and first.content
    assert client.get(url).status_code == 404  # once only
    events = client.get(
        f"{API}/audit", params={"action": "report.link_download"}, headers=admin
    ).json()
    outcomes = [item["outcome"] for item in events["events"]]
    assert outcomes.count("denied") == 3 and len(outcomes) == 4


def test_every_installed_format_ends_up_in_the_manifest(
    ready: tuple[TestClient, dict[str, str], str],
) -> None:
    client, admin, _sample = ready
    # One small file: the PDF of the sample project is a hundred pages and tests nothing more.
    scan_id = small_scan(client, admin, "L2")
    url = f"{API}/scans/{scan_id}/reports/manifest"
    steps: list[tuple[str, int]] = []
    answer = client.get(url, headers={**admin, "Prefer": "wait=1"})
    while answer.status_code == 202:  # each request is short, however long the PDF takes
        steps.append((answer.json()["rendering"], answer.json()["rendered"]))
        answer = client.get(url, headers={**admin, "Prefer": "wait=1"})
    assert answer.status_code == 200, answer.text
    assert [done for _, done in steps] == sorted(done for _, done in steps)
    files = {item["file"] for item in answer.json()["files"]}
    assert {"report.html", "report.docx", "report.xlsx", "report.sarif", "report.csv"} <= files
    assert ("report.pdf" in files) == (not check_prerequisites())


def test_bulk_triage_is_all_or_nothing(ready: tuple[TestClient, dict[str, str], str]) -> None:
    client, admin, scan_id = ready
    page = client.get(f"{API}/findings", params={"scan_id": scan_id, "limit": 3}, headers=admin)
    ids = [item["id"] for item in page.json()["items"]]
    assert ids
    refused = client.post(
        f"{API}/findings/bulk",
        json={"ids": [*ids, "fnd_missing"], "status": "confirmed", "comment": "reviewed"},
        headers=admin,
    )
    assert refused.status_code == 404
    for fid in ids:
        assert client.get(f"{API}/findings/{fid}", headers=admin).json()["status"] == "open"
    done = client.post(
        f"{API}/findings/bulk",
        json={"ids": ids, "status": "confirmed", "comment": "reviewed together"},
        headers=admin,
    )
    assert done.status_code == 200 and done.json()["changed"] == len(ids)
    for fid in ids:
        assert client.get(f"{API}/findings/{fid}", headers=admin).json()["status"] == "confirmed"
    too_many = client.post(
        f"{API}/findings/bulk",
        json={"ids": [f"f{i}" for i in range(201)], "status": "open", "comment": "x"},
        headers=admin,
    )
    assert too_many.status_code in {400, 422}


@pytest.mark.parametrize("status", ["false_positive", "accepted_risk"])
def test_dismissing_a_finding_needs_a_reason_one_by_one_and_in_bulk(
    ready: tuple[TestClient, dict[str, str], str], status: str
) -> None:
    client, admin, scan_id = ready
    page = client.get(f"{API}/findings", params={"scan_id": scan_id, "limit": 20}, headers=admin)
    fid = next(item["id"] for item in page.json()["items"] if item["status"] == "open")
    for comment in ({}, {"comment": "  "}):
        one = client.patch(f"{API}/findings/{fid}", json={"status": status, **comment},
                           headers=admin)  # fmt: skip
        bulk = client.post(f"{API}/findings/bulk", json={"ids": [fid], "status": status, **comment},
                           headers=admin)  # fmt: skip
        for refused in (one, bulk):
            assert refused.status_code == 400
            assert refused.json()["error"]["code"] == "reason_required"
    assert client.get(f"{API}/findings/{fid}", headers=admin).json()["status"] == "open"


def test_the_keys_of_a_vault_are_changed(ready: tuple[TestClient, dict[str, str], str]) -> None:
    client, admin, scan_id = ready
    entries = client.get(f"{API}/scans/{scan_id}/ledger", headers=admin).json()["entries"]
    payload = f"{API}/scans/{scan_id}/ledger/{entries[0]['seq']}"
    before = client.get(payload, headers=admin).json()["payload_text"]
    assert before

    def row() -> Any:
        found = client.get(f"{API}/vault", headers=admin).json()["vaults"]
        return next(item for item in found if item["scan_id"] == scan_id)

    assert row()["rotated_at"] is None
    done = client.post(f"{API}/vault/{scan_id}/rotate", headers=admin)
    assert done.status_code == 200, done.text
    assert done.json()["records"] == row()["records"] > 0
    assert done.json()["ledger_key_moved"] is True
    assert row()["rotated_at"] is not None
    assert client.get(payload, headers=admin).json()["payload_text"] == before
    encoded = base64.b64encode(b"a passphrase of somebody").decode()
    other = {**admin, "X-CodeKavach-New-Vault-Passphrase": encoded}
    refused = client.post(f"{API}/vault/{scan_id}/rotate", headers=other)
    assert refused.status_code == 400
    assert refused.json()["error"]["code"] == "new_passphrase_unused"
    assert client.post(f"{API}/vault/scn_none/rotate", headers=admin).status_code == 404
    events = client.get(f"{API}/audit", headers=admin).json()
    assert "vault.rotate" in json.dumps(events)


def test_a_vault_is_not_changed_while_its_scan_runs(
    ready: tuple[TestClient, dict[str, str], str],
) -> None:
    client, admin, scan_id = ready
    state = client.app.state.server  # type: ignore[attr-defined]

    def set_status(status: str) -> None:
        with state.db.transaction() as session:
            session.get(ScanRow, scan_id).status = status

    token = client.get(f"{API}/vault/{scan_id}/confirmation", headers=admin).json()["confirm"]
    set_status("running")
    try:
        for action, body in (("rotate", {}), ("destroy", {"confirm": token})):
            refused = client.post(f"{API}/vault/{scan_id}/{action}", json=body, headers=admin)
            assert refused.status_code == 409
            assert refused.json()["error"]["code"] == "scan_running"
    finally:
        set_status("completed")


def test_a_vault_in_use_is_not_called_a_wrong_token(
    ready: tuple[TestClient, dict[str, str], str],
) -> None:
    client, admin, scan_id = ready
    state = client.app.state.server  # type: ignore[attr-defined]
    with state.db.transaction() as session:
        workspace = Path(session.get(ScanRow, scan_id).workspace)
    token = client.get(f"{API}/vault/{scan_id}/confirmation", headers=admin).json()["confirm"]
    with in_use(vault_path(ScanPaths(workspace).state_dir)):
        for action, body in (("rotate", {}), ("destroy", {"confirm": token})):
            refused = client.post(f"{API}/vault/{scan_id}/{action}", json=body, headers=admin)
            assert refused.status_code == 409
            assert refused.json()["error"]["code"] == "vault_in_use"


def test_vault_destruction_needs_its_token(ready: tuple[TestClient, dict[str, str], str]) -> None:
    client, admin, _sample = ready
    scan_id = small_scan(client, admin, "L3")  # the others still need the vault of theirs
    wrong = client.post(f"{API}/vault/{scan_id}/destroy", json={"confirm": "nope"}, headers=admin)
    assert wrong.status_code == 409
    token = client.get(f"{API}/vault/{scan_id}/confirmation", headers=admin)
    assert token.status_code == 200, token.text
    destroyed = client.post(
        f"{API}/vault/{scan_id}/destroy", json={"confirm": token.json()["confirm"]}, headers=admin
    )
    assert destroyed.status_code == 200, destroyed.text
    assert destroyed.json()["records_removed"] >= 0
    assert client.get(f"{API}/vault/{scan_id}/confirmation", headers=admin).status_code == 404
    assert client.post(f"{API}/vault/{scan_id}/rotate", headers=admin).status_code == 404


def test_trends_show_posture_new_and_fixed(ready: tuple[TestClient, dict[str, str], str]) -> None:
    client, admin, scan_id = ready
    body = client.get(f"{API}/trends", headers=admin).json()
    assert body["scans"], body
    point = next(item for item in body["scans"] if item["scan_id"] == scan_id)
    assert 0 <= point["posture"] <= 100
    assert point["open_total"] == sum(point["open"].values())
    far = client.get(f"{API}/trends", params={"window_days": 10**12}, headers=admin)
    assert far.status_code == 200, far.text  # no calendar goes back that far
    assert point["new"] is None  # the first scan of the project has nothing to compare with
    assert all(item["cwe"].startswith("CWE-") for item in body["top_cwes"])
    assert "mttr_days" in body and "critical 10" in body["posture_scale"]


def test_an_accepted_risk_with_an_expiry_opens_again_after_it(
    ready: tuple[TestClient, dict[str, str], str],
) -> None:
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    from codekavach.server.db.models import FindingRow  # noqa: PLC0415

    client, admin, scan_id = ready
    page = client.get(f"{API}/findings", params={"scan_id": scan_id, "limit": 20}, headers=admin)
    fid = next(item["id"] for item in page.json()["items"] if item["status"] == "open")
    later = (datetime.now(UTC).date() + timedelta(days=30)).isoformat()
    past = (datetime.now(UTC).date() - timedelta(days=1)).isoformat()
    url = f"{API}/findings/{fid}"
    bad = client.patch(url, json={"status": "accepted_risk", "risk_expires_on": past,
                                  "comment": "x"}, headers=admin)  # fmt: skip
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "expiry_in_the_past"
    bad = client.patch(url, json={"status": "confirmed", "risk_expires_on": later}, headers=admin)
    assert bad.json()["error"]["code"] == "expiry_without_acceptance"
    bad = client.patch(url, json={"status": "accepted_risk", "risk_expires_on": later},
                       headers=admin)  # fmt: skip
    assert bad.json()["error"]["code"] == "reason_required"
    bad = client.patch(url, json={"status": "accepted_risk", "comment": "vendor fix due"},
                       headers=admin)  # fmt: skip
    assert bad.status_code == 400 and bad.json()["error"]["code"] == "expiry_required"
    ok = client.patch(url, json={"status": "accepted_risk", "risk_expires_on": later,
                                 "comment": "vendor fix due"}, headers=admin)  # fmt: skip
    assert ok.status_code == 200, ok.text
    assert ok.json()["risk_expires_on"] == later
    same = client.patch(url, json={"status": "accepted_risk"}, headers=admin)
    assert same.status_code == 200 and same.json()["risk_expires_on"] == later
    longer = (datetime.now(UTC).date() + timedelta(days=60)).isoformat()
    bulk = {"ids": [fid], "status": "accepted_risk", "risk_expires_on": longer}
    moved = client.post(f"{API}/findings/bulk", json={**bulk, "comment": "vendor is late"},
                        headers=admin)  # fmt: skip
    assert moved.status_code == 200 and moved.json()["changed"] == 1
    renewed = client.get(url, headers=admin).json()
    assert renewed["risk_expires_on"] == longer
    assert renewed["history"][-1]["comment"] == "vendor is late"
    again = client.post(f"{API}/findings/bulk", json={**bulk, "comment": "again"}, headers=admin)
    assert again.json()["changed"] == 0
    state = client.app.state.server  # type: ignore[attr-defined]
    with state.db.transaction() as session:
        row = session.get(FindingRow, fid)
        assert row is not None
        row.risk_expires_on = datetime.now(UTC).date() - timedelta(days=2)
    assert state.sweep_retention()["risk_acceptances_expired"] == 1
    body = client.get(url, headers=admin).json()
    assert body["status"] == "open" and body["risk_expires_on"] is None
    history = client.get(f"{url}/history", headers=admin).json()
    assert any("risk acceptance ended" in (item.get("comment") or "") for item in history)


def test_the_sweep_deletes_cached_answers_past_their_time_from_stored_scans(
    ready: tuple[TestClient, dict[str, str], str],
) -> None:
    client, _admin, scan = ready
    state = client.app.state.server  # type: ignore[attr-defined]
    with state.db.transaction() as session:
        row = session.get(ScanRow, scan)
        assert row is not None and row.workspace
        answers = ScanPaths(Path(row.workspace)).state_dir / ANSWERS_DIR / "aa"
    answers.mkdir(parents=True, exist_ok=True)
    old, young = answers / ("a" * 64), answers / ("b" * 64)
    for path in (old, young):
        path.write_bytes(b"x")
    os.utime(old, (1.0, 1.0))
    assert state.sweep_retention()["cached_answers"] == 1
    assert young.exists() and not old.exists()
