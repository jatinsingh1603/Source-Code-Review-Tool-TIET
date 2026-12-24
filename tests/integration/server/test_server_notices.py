"""Every switch of Settings, Notifications decides what the bell shows (#273)."""

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server import notices
from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import FindingRow, Project, ScanRow, utcnow
from codekavach.server.db.tenancy import DEFAULT_TENANT
from codekavach.server.routers import scans as scan_routes
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"
PASSWORD = "a-long-password-1"  # pragma: allowlist secret
SCAN_EVENTS = {"critical_finding", "privacy_blocked", "exposure_budget",
               "ledger_verification_failed"}  # fmt: skip
Headers = dict[str, str]


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    config = ServerConfig(
        data_dir=tmp_path, ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
        force_password_change=False, seed=False,
    )  # fmt: skip
    with TestClient(create_app(config)) as test_client:
        yield test_client


def _add_scan(
    client: TestClient,
    scan_id: str,
    fingerprints: dict[str, str],
    privacy: dict[str, Any] | None = None,
    tenant: str | None = None,
) -> None:
    """A finished scan with ``fingerprint -> severity``, noticed as the scan job does it."""
    now = utcnow()
    with client.app.state.server.db.transaction() as session:  # type: ignore[attr-defined]
        project = f"p-{tenant or 'own'}"
        if session.get(Project, project) is None:
            session.add(Project(id=project, name=project, source_type="upload", tenant_id=tenant))
            session.flush()
        row = ScanRow(id=scan_id, project_id=project, tenant_id=tenant, status="completed",
                      created_at=now, started_at=now, finished_at=now,
                      privacy=privacy or {})  # fmt: skip
        session.add(row)
        session.flush()
        for name, severity in fingerprints.items():
            session.add(FindingRow(id=f"{scan_id}-{name}", scan_id=scan_id, title="Finding",
                                   severity=severity, fingerprint=name,
                                   tenant_id=tenant))  # fmt: skip
        session.flush()
        notices.record_scan(session, row, budget_pct=2.0, privacy_failures=1)


BAD: dict[str, Any] = {
    "blocked": 2,
    "chain_ok": False,
    "disclosure": {"repository_fraction_pct": 1.7},
}


def _login(client: TestClient, username: str = "admin", password: str = ADMIN_PASSWORD) -> Headers:
    body = {"username": username, "password": password}
    token = client.post(f"{API}/auth/login", json=body).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def _member(client: TestClient, admin: Headers, name: str, role: str) -> tuple[str, Headers]:
    body = {"username": name, "password": PASSWORD, "role": role, "full_name": name,
            "email": f"{name}@kavachbank.invalid"}  # fmt: skip
    made = client.post(f"{API}/users", json=body, headers=admin).json()
    return made["id"], _login(client, name, PASSWORD)


def _titles(client: TestClient, headers: Headers) -> dict[str, str]:
    items = client.get(f"{API}/notifications", headers=headers).json()["items"]
    return {item["event"]: item["title"] for item in items if item["event"] in SCAN_EVENTS}


def test_each_event_shows_when_on_and_not_when_off(client: TestClient) -> None:
    _add_scan(client, "s1", {"a": "critical", "b": "high", "c": "low"}, BAD)
    admin = _login(client)
    assert _titles(client, admin) == {
        "critical_finding": "2 new Critical or High findings: p-own",
        "privacy_blocked": "3 model requests were stopped by the privacy checks: p-own",
        "exposure_budget": "A scan used 85% of its exposure budget: p-own",
        "ledger_verification_failed": "The egress ledger failed verification: p-own",
    }
    for event in SCAN_EVENTS:
        off = client.patch(f"{API}/me/notifications", json={"events": {event: {"in_app": False}}},
                           headers=admin)  # fmt: skip
        assert off.json()["events"][event] == {"in_app": False}
        assert set(_titles(client, admin)) == SCAN_EVENTS - {event}
        client.patch(f"{API}/me/notifications", json={"events": {event: {"in_app": True}}},
                     headers=admin)  # fmt: skip


def test_a_clean_scan_and_unchanged_findings_raise_nothing(client: TestClient) -> None:
    quiet = {"blocked": 0, "chain_ok": True, "disclosure": {"repository_fraction_pct": 1.5}}
    _add_scan(client, "s1", {"a": "critical"})
    _add_scan(client, "s2", {"a": "critical", "b": "low"}, quiet)
    items = client.get(f"{API}/notifications", headers=_login(client)).json()["items"]
    links = {(item["event"], item["link"]) for item in items if item["event"] in SCAN_EVENTS}
    assert links == {
        ("critical_finding", "/findings?scan=s1&view=crit"),
        ("privacy_blocked", "/privacy/ledger?scan=s1"),  # one privacy step failed in each scan
        ("privacy_blocked", "/privacy/ledger?scan=s2"),
    }


def test_a_viewer_is_not_told_about_the_ledger(client: TestClient) -> None:
    _add_scan(client, "s1", {"a": "critical"}, BAD)
    _, viewer = _member(client, _login(client), "vik", "viewer")
    assert set(_titles(client, viewer)) == {"critical_finding"}
    offered = client.get(f"{API}/me/notifications", headers=viewer).json()["events"]
    assert set(offered) == {"scan_completed", "scan_failed", "critical_finding"}


def test_another_organisation_does_not_hear_of_it(client: TestClient) -> None:
    admin = _login(client)
    org = client.post(f"{API}/orgs", json={"name": "Acme", "slug": "acme"}, headers=admin).json()
    user, _ = _member(client, admin, "asha", "admin")
    url = f"{API}/orgs/{org['id']}/members/{user}"
    assert client.put(url, json={"role": "admin"}, headers=admin).status_code == 200
    client.delete(f"{API}/orgs/{DEFAULT_TENANT}/members/{user}", headers=admin)
    _add_scan(client, "s1", {"a": "critical"}, BAD)
    _add_scan(client, "s2", {"a": "critical"}, tenant=org["id"])
    theirs = _login(client, "asha", PASSWORD)
    assert _titles(client, theirs)["critical_finding"] == "1 new Critical or High finding: " + (
        f"p-{org['id']}"
    )
    assert "ledger_verification_failed" not in _titles(client, theirs)
    assert "ledger_verification_failed" in _titles(client, admin)


def test_a_failed_check_of_a_ledger_is_a_notice_and_is_unread_again(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add_scan(client, "s1", {}, {"chain_ok": True})

    class Broken:
        ok, status, detail, entries, reason = False, "broken", "entry 2", 3, "entry_hash"
        guarantee, seal = None, "none"
        reader = SimpleNamespace(orphaned_payloads=tuple)

        def verify(self, _terms: Path | None, _expected: str | None = None) -> list[Any]:
            return []

        def chain(self, _recorded: str | None = None) -> "Broken":
            return self

        def records(self) -> list[Any]:
            return []

    monkeypatch.setattr(scan_routes, "scan_payloads", lambda *_args: Broken())
    admin = _login(client)
    assert "ledger_verification_failed" not in _titles(client, admin)
    for _ in range(2):
        client.post(f"{API}/notifications/read", headers=admin)
        checked = client.post(f"{API}/scans/s1/ledger/verify", headers=admin)
        assert checked.json()["ok"] is False
        items = client.get(f"{API}/notifications", headers=admin).json()["items"]
        failed = [item for item in items if item["event"] == "ledger_verification_failed"]
        assert [item["read"] for item in failed] == [False]
