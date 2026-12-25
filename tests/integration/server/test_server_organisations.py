"""An administrator of one organisation administers that organisation and nothing else (ADR-0014).

The first test is the reproduction of the audit: a viewer who administers only Acme took over the
server through ``/users``, ``/policy`` and ``/settings`` (#273, #290).
"""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server import audit
from codekavach.server.admin_init import init_admin
from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.engine import Database
from codekavach.server.db.models import Membership, Project, SettingRow, User, utcnow
from codekavach.server.db.tenancy import (
    ADOPTED_KEY,
    DEFAULT_TENANT,
    TenantId,
    TenantMismatchError,
    add_member,
    adopt_accounts,
    bootstrap_tenant,
    ensure_default_tenant,
    scope_for,
)
from tests.support.server import ADMIN_PASSWORD as ADMIN

API = "/api/v1"
PASSWORD = "a-long-password-1"  # pragma: allowlist secret
Headers = dict[str, str]


def _config(data: Path, **changes: Any) -> ServerConfig:
    return ServerConfig(data_dir=data, ui_dir=None, workers=1, admin_password=ADMIN,
                        force_password_change=False,
                        login_attempts_per_minute=1000, seed=False, **changes)  # fmt: skip


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(_config(tmp_path))) as test_client:
        yield test_client


def _login(client: TestClient, username: str, password: str = PASSWORD) -> Headers:
    response = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def _account(client: TestClient, by: Headers, name: str, role: str = "viewer") -> str:
    body = {"username": name, "password": PASSWORD, "role": role}
    response = client.post(f"{API}/users", json=body, headers=by)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _org(client: TestClient, admin: Headers, slug: str) -> str:
    response = client.post(f"{API}/orgs", json={"name": slug, "slug": slug}, headers=admin)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _member(client: TestClient, by: Headers, org: str, user: str, role: str) -> int:
    url = f"{API}/orgs/{org}/members/{user}"
    return int(client.put(url, json={"role": role}, headers=by).status_code)


def _in(headers: Headers, org: str) -> Headers:
    return {**headers, "X-CodeKavach-Tenant": org}


def test_the_admin_of_one_organisation_cannot_take_over_the_server(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    eve_id = _account(client, admin, "eve")
    assert _member(client, admin, acme, eve_id, "admin") == 200
    eve = _in(_login(client, "eve"), acme)

    listed = client.get(f"{API}/users", headers=eve).json()
    assert {row["username"] for row in listed} == {"admin", "eve"}  # admin made Acme: a member
    admin_id = next(row["id"] for row in listed if row["username"] == "admin")

    stolen = client.patch(f"{API}/users/{admin_id}", json={"password": "eves-password"},
                          headers=eve)  # fmt: skip
    assert stolen.status_code == 403 and stolen.json()["error"]["code"] == "account_shared"
    for method, path, body in (
        ("PATCH", f"/users/{admin_id}", {"active": False}),
        ("POST", f"/users/{admin_id}/revoke", None),
        ("DELETE", f"/users/{admin_id}", None),
        ("PUT", "/policy", {"toml": "policy_version = 1\n"}),
        ("PUT", "/settings", {"org_name": "Eve"}),
        ("POST", "/orgs", {"name": "Eve", "slug": "eve"}),
        ("POST", "/retention/sweep", None),
        ("GET", "/system/health", None),
    ):
        response = client.request(method, f"{API}{path}", json=body, headers=eve)
        assert response.status_code == 403, f"{method} {path}: {response.text}"
    assert _login(client, "admin", ADMIN)  # the password still is the administrator's
    # The role in Acme is Acme's to change, and it changes nothing elsewhere.
    demoted = client.put(f"{API}/users/{admin_id}/role", json={"role": "viewer"}, headers=eve)
    assert demoted.status_code == 200 and demoted.json()["tokens_revoked"] == 0
    me = client.get(f"{API}/auth/me", headers=admin).json()
    assert me["role"] == "admin" and me["operator"] is True
    assert {(o["slug"], o["role"]) for o in me["organisations"]} == {
        ("default", "admin"),
        ("acme", "viewer"),
    }


def test_an_organisation_runs_its_own_accounts(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    lead = _login(client, "lead") if _account(client, _in(admin, acme), "lead", "admin") else {}
    # Without a header the lead acts in Acme, the only organisation they belong to.
    me = client.get(f"{API}/me", headers=lead).json()
    assert (me["tenant_id"], me["role"], me["operator"]) == (acme, "admin", False)
    assert "users:admin" in me["permissions"] and "settings:write" not in me["permissions"]

    dev_id = _account(client, lead, "acme-dev", "developer")
    dev = _login(client, "acme-dev")
    token = client.post(f"{API}/me/tokens", json={"name": "ci"}, headers=dev).json()
    assert [t["id"] for t in client.get(f"{API}/tokens", headers=lead).json()] == [token["id"]]
    changed = client.patch(f"{API}/users/{dev_id}", headers=lead,
                           json={"role": "auditor", "display_name": "Asha"})  # fmt: skip
    assert changed.status_code == 200
    assert (changed.json()["role"], changed.json()["display_name"]) == ("auditor", "Asha")
    assert client.get(f"{API}/me", headers=dev).status_code == 401  # signed out by the change
    assert client.delete(f"{API}/tokens/{token['id']}", headers=lead).status_code == 200
    assert client.post(f"{API}/users/{dev_id}/revoke", headers=lead).status_code == 200
    assert client.delete(f"{API}/users/{dev_id}", headers=lead).status_code == 200
    # The operator sees the accounts of every organisation, each with its role there.
    rows = {row["username"]: row for row in client.get(f"{API}/users", headers=admin).json()}
    assert rows["lead"]["organisations"] == [{"id": acme, "role": "admin"}]
    refused = client.put(f"{API}/users/{rows['lead']['id']}/role", json={"role": "viewer"},
                         headers=admin)  # fmt: skip
    assert refused.status_code == 409 and refused.json()["error"]["code"] == "not_a_member"


def test_only_an_operator_adds_an_account_that_is_not_a_member(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    _account(client, _in(admin, acme), "lead", "admin")
    outsider = _account(client, admin, "outsider")
    lead = _login(client, "lead")
    assert _member(client, lead, acme, outsider, "viewer") == 404
    assert _member(client, lead, acme, "usr_unknown", "viewer") == 404
    assert _member(client, admin, acme, outsider, "viewer") == 200
    assert _member(client, lead, acme, outsider, "developer") == 200
    me = client.get(f"{API}/me", headers=lead).json()
    assert _member(client, lead, acme, me["id"], "viewer") == 409


def test_the_members_of_an_organisation_are_listed_for_its_administrators(
    client: TestClient,
) -> None:
    admin = _login(client, "admin", ADMIN)
    acme, other = _org(client, admin, "acme"), _org(client, admin, "other")
    _account(client, _in(admin, acme), "lead", "admin")
    _account(client, _in(admin, acme), "dev", "developer")
    lead, dev = _login(client, "lead"), _login(client, "dev")
    listed = client.get(f"{API}/orgs/{acme}/members", headers=lead).json()
    assert [(row["username"], row["role"], row["active"]) for row in listed] == [
        ("admin", "admin", True), ("dev", "developer", True), ("lead", "admin", True)]  # fmt: skip
    assert set(listed[0]) == {"id", "username", "display_name", "active", "role"}
    assert client.get(f"{API}/orgs/{other}/members", headers=lead).status_code == 404
    assert client.get(f"{API}/orgs/{acme}/members", headers=dev).status_code == 403


def test_a_role_change_takes_effect_for_every_account(client: TestClient) -> None:
    """The first administrator's role came from a membership the change did not touch."""
    admin = _login(client, "admin", ADMIN)
    second = _account(client, admin, "second", "admin")
    first = next(r for r in client.get(f"{API}/users", headers=admin).json()
                 if r["username"] == "admin")  # fmt: skip
    other = _login(client, "second")
    changed = client.put(f"{API}/users/{first['id']}/role", json={"role": "viewer"}, headers=other)
    assert changed.status_code == 200 and changed.json()["role"] == "viewer"
    demoted = _login(client, "admin", ADMIN)
    assert client.get(f"{API}/me", headers=demoted).json()["role"] == "viewer"
    assert client.get(f"{API}/users", headers=demoted).status_code == 403
    assert _member(client, other, DEFAULT_TENANT, first["id"], "auditor") == 200
    assert client.get(f"{API}/audit", headers=demoted).status_code == 200
    assert second


def test_an_account_without_an_organisation_acts_nowhere(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    dev_id = _account(client, admin, "dev", "admin")
    dev = _login(client, "dev")
    removed = client.delete(f"{API}/orgs/{DEFAULT_TENANT}/members/{dev_id}", headers=admin)
    assert removed.status_code == 200
    refused = client.get(f"{API}/projects", headers=dev)
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "no_organisation"
    body = {"username": "dev", "password": PASSWORD}
    assert client.post(f"{API}/auth/login", json=body).status_code == 403
    acme = _org(client, admin, "acme")
    assert _member(client, admin, acme, dev_id, "viewer") == 200
    named = client.get(f"{API}/projects", headers=_in(dev, DEFAULT_TENANT))
    assert named.status_code == 403 and named.json()["error"]["code"] == "tenant_forbidden"
    assert client.get(f"{API}/me", headers=dev).json()["role"] == "viewer"


def test_each_organisation_reads_its_own_figures_and_audit_events(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    _account(client, _in(admin, acme), "lead", "admin")
    lead = _login(client, "lead")
    for headers, names in ((admin, ("one", "two")), (lead, ("ours",))):
        for name in names:
            body = {"name": name, "source": {"type": "upload"}}
            assert client.post(f"{API}/projects", json=body, headers=headers).status_code == 201
    assert client.get(f"{API}/stats", headers=admin).json()["projects"] == 2
    assert client.get(f"{API}/stats", headers=lead).json()["projects"] == 1
    client.put(f"{API}/settings", json={"org_name": "x"}, headers=lead)  # refused, and recorded
    audit.flush(client.app.state.server.db)  # type: ignore[attr-defined]
    own = client.get(f"{API}/audit", headers=lead).json()
    seen = [(e["actor"], e["action"], e["outcome"]) for e in own["events"]]
    assert seen == [
        ("lead", f"PUT {API}/settings", "denied"),
        ("lead", "project.create", "allowed"),
        ("lead", "auth.login", "allowed"),
        ("admin", "user.create", "allowed"),
        ("admin", "tenant.create", "allowed"),
    ]
    assert own["chain_intact"] is True and own["checked"] == own["total"] == 5
    server = client.get(f"{API}/audit", headers=admin).json()
    assert "lead" not in {e["actor"] for e in server["events"]}
    assert server["checked"] > own["checked"]  # the chain itself runs through every event
    kept = client.get(f"{API}/retention", headers=lead).json()
    assert kept["scans"] == 0 and kept["database_bytes"] is None
    assert client.get(f"{API}/retention", headers=admin).json()["database_bytes"] > 0


def test_server_paths_and_the_server_github_token_are_the_operators(client: TestClient) -> None:
    from codekavach.server.db.models import Project, ScanRow  # noqa: PLC0415

    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    _account(client, _in(admin, acme), "lead", "admin")
    lead = _login(client, "lead")
    body = {"name": "etc", "source": {"type": "path", "path": "/etc"}}
    assert client.post(f"{API}/projects", json=body, headers=lead).status_code == 403
    with client.app.state.server.db.transaction() as session:  # type: ignore[attr-defined]
        session.add(Project(id="prj_a", name="a", source_type="upload", tenant_id=acme))
        session.flush()
        session.add(ScanRow(id="scn_a", project_id="prj_a", tenant_id=acme, status="completed",
                            core_scan_id="core", workspace="/nonexistent",
                            finished_at=utcnow()))  # fmt: skip
    url = f"{API}/scans/scn_a/sync/github"
    with_token = {"repo": "a/b", "token_ref": "env:GITHUB_TOKEN"}
    refused = client.post(url, json=with_token, headers=lead)
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "operator_required"
    assert client.post(url, json={"repo": "a/b"}, headers=lead).status_code == 200


def test_where_the_server_keeps_a_key_is_the_operators_to_know(
    client: TestClient, tmp_path_factory: pytest.TempPathFactory
) -> None:
    key_file = tmp_path_factory.mktemp("secrets") / "agentrouter.key"
    key_file.write_text("synthetic", encoding="utf-8")
    config = client.app.state.server.config  # type: ignore[attr-defined]
    config.provider_key_refs = (f"file:{key_file}",)
    admin = _login(client, "admin", ADMIN)
    refs = {"provider_key_refs": {"agentrouter": f"file:{key_file}"}}
    assert client.put(f"{API}/settings", json=refs, headers=admin).status_code == 200
    incomplete = {"provider_key_refs": {"openai": "env:OPENAI_API_KEY"}}
    refused = client.put(f"{API}/settings", json=incomplete, headers=admin)
    assert refused.status_code == 400
    assert refused.json()["error"]["code"] == "provider_incomplete"
    acme = _org(client, admin, "acme")
    eve = _account(client, admin, "eve")
    assert _member(client, admin, acme, eve, "admin") == 200

    def row(headers: Headers) -> dict[str, Any]:
        response = client.get(f"{API}/providers", headers=headers)
        assert response.status_code == 200, response.text
        return next(item for item in response.json() if item["id"] == "agentrouter")

    assert row(admin)["key_refs"] == [f"file:{key_file}"]
    login = _login(client, "eve")
    for headers in (login, _in(login, acme)):
        seen = row(headers)
        assert str(key_file) not in str(seen)
        assert seen["key_refs"] == ["set by the operator"]
        assert seen["key_ref_status"] == [
            {"ref": "set by the operator", "state": "set", "present": True}
        ]


def test_a_server_path_saved_before_the_rule_is_not_read_for_another_organisation(
    client: TestClient, tmp_path: Path
) -> None:
    """Administrators of any organisation could save one; the row must not outlive the fix."""
    host = tmp_path / "host"
    host.mkdir()
    (host / "private.py").write_text("limit = 1\n", encoding="utf-8")
    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    state = client.app.state.server  # type: ignore[attr-defined]
    with state.db.transaction() as session:
        for name, tenant in (("theirs", acme), ("ours", DEFAULT_TENANT)):
            session.add(Project(id=name, name=name, source_type="path", source_path=str(host),
                                tenant_id=tenant))  # fmt: skip
    outcomes = {}
    for project, headers in (("theirs", _in(admin, acme)), ("ours", admin)):
        counted = client.get(f"{API}/projects/{project}/inventory", headers=headers).json()
        started = client.post(f"{API}/projects/{project}/scans", json={"provider": "mock"},
                              headers=headers)  # fmt: skip
        assert started.status_code == 201, started.text
        scan = started.json()["id"]
        state.runner.wait(scan, timeout=120)
        row = client.get(f"{API}/scans/{scan}", headers=headers).json()
        copied = (state.config.scans_dir / scan / "src" / "private.py").is_file()
        outcomes[project] = (row["status"], copied, counted["totals"] is not None)
    assert outcomes == {"theirs": ("failed", False, False), "ours": ("completed", True, True)}


def test_the_baseline_of_a_comparison_is_a_scan_of_the_same_project(client: TestClient) -> None:
    from codekavach.server.db.models import Project, ScanRow  # noqa: PLC0415

    admin = _login(client, "admin", ADMIN)
    with client.app.state.server.db.transaction() as session:  # type: ignore[attr-defined]
        for name in ("a", "b"):
            session.add(Project(id=f"prj_{name}", name=name, source_type="upload"))
            session.flush()
            session.add(ScanRow(id=f"scn_{name}", project_id=f"prj_{name}", status="completed",
                                finished_at=utcnow()))  # fmt: skip
    for path in ("/scans/scn_a/findings?baseline=", "/findings?scan_id=scn_a&baseline="):
        for baseline in ("scn_b", "scn_unknown"):
            response = client.get(f"{API}{path}{baseline}", headers=admin)
            assert response.status_code == 404
            assert response.json()["error"]["code"] == "baseline_not_found"


# --- the first administrator, and databases of older releases -------------------------------


def test_init_admin_of_another_organisation_does_not_run_the_server(tmp_path: Path) -> None:
    config = _config(tmp_path)
    init_admin(config, email="ops@example.org", password=PASSWORD, tenant_slug="default")
    init_admin(config, email="lead@acme.test", password=PASSWORD, tenant_slug="acme")
    with TestClient(create_app(config)) as client:
        lead, ops = _login(client, "lead@acme.test"), _login(client, "ops@example.org")
        me = client.get(f"{API}/me", headers=lead).json()
        assert me["role"] == "admin" and me["operator"] is False
        assert [org["slug"] for org in me["organisations"]] == ["acme"]
        assert client.put(f"{API}/settings", json={}, headers=lead).status_code == 403
        assert client.put(f"{API}/settings", json={}, headers=ops).status_code == 200


def _user(
    db: Database, name: str, role: str, member: dict[str, str] | None = None, active: bool = True
) -> None:
    with db.transaction() as session:
        user = User(id=name, username=name, role=role, password_hash="x", active=active)
        session.add(user)
        session.flush()
        for tenant, held in (member or {}).items():
            session.add(Membership(tenant_id=tenant, user_id=name, role=held))


@pytest.fixture
def old(tmp_path: Path) -> Iterator[Database]:
    """A database as a release before ADR-0014 left it: roles only partly in memberships."""
    db = Database(tmp_path / "old.db")
    with db.transaction() as session:
        ensure_default_tenant(session)
        bootstrap_tenant(session, name="Acme", slug="acme", tenant_id="acme")
    yield db
    db.dispose()


def _roles(db: Database) -> dict[str, str]:
    with db.transaction() as session:
        users = {user.id: user.role for user in session.query(User)}
        found = {}
        for name, account_role in users.items():
            row = session.get(Membership, (DEFAULT_TENANT, name))
            if row is not None:
                assert row.role == account_role  # never two answers to one question
                found[name] = row.role
        return found


def test_older_accounts_keep_the_access_they_were_given(old: Database) -> None:
    default = str(DEFAULT_TENANT)
    _user(old, "root", "admin", {default: "admin"})
    _user(old, "dev", "developer")
    _user(old, "demoted", "viewer", {default: "admin"})  # PUT /users/{id}/role wrote one side
    _user(old, "acme-lead", "admin", {"acme": "admin"})  # serve init-admin --tenant acme
    with old.transaction() as session:
        assert adopt_accounts(session) == 3
    assert _roles(old) == {"root": "admin", "dev": "developer", "demoted": "viewer"}
    with old.transaction() as session:
        assert scope_for(session, "acme-lead").tenant_id == "acme"
        with pytest.raises(TenantMismatchError):
            scope_for(session, "acme-lead", DEFAULT_TENANT)
        # Once only: a later removal is not undone at the next start.
        removed = session.get(Membership, (DEFAULT_TENANT, "dev"))
        assert removed is not None
        session.delete(removed)
    with old.transaction() as session:
        assert adopt_accounts(session) == 0
        assert session.get(SettingRow, ADOPTED_KEY) is not None
    assert "dev" not in _roles(old)


def test_adoption_never_leaves_the_server_without_an_operator(old: Database) -> None:
    """A server from before tenancy whose only administrator then created an organisation."""
    _user(old, "root", "admin", {"acme": "admin"})
    _user(old, "gone", "admin", active=False)
    with old.transaction() as session:
        adopt_accounts(session)
    assert _roles(old)["root"] == "admin"


def test_the_account_role_follows_the_default_membership(old: Database) -> None:
    _user(old, "dev", "viewer")
    with old.transaction() as session:
        add_member(session, DEFAULT_TENANT, "dev", "auditor")
        add_member(session, TenantId("acme"), "dev", "admin")
    assert _roles(old) == {"dev": "auditor"}


def test_reports_carry_the_text_of_their_own_organisation(
    client: TestClient, tmp_path: Path
) -> None:
    from codekavach.config import Settings  # noqa: PLC0415

    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    lead = _account(client, admin, "lead")
    assert _member(client, admin, acme, lead, "admin") == 200
    in_acme = _in(_login(client, "lead"), acme)
    ours = {"org_name": "Operator Ltd", "report_title": "Operator review",
            "classification": "Operator only"}  # fmt: skip
    assert client.put(f"{API}/settings", json=ours, headers=admin).status_code == 200
    state = client.app.state.server  # type: ignore[attr-defined]

    def printed(tenant: str | None) -> tuple[str | None, str, str]:
        reporting = state.report_settings(Settings(), tenant).reporting
        return reporting.auditor, reporting.title, reporting.classification

    assert printed(None) == printed(DEFAULT_TENANT) == tuple(ours.values())
    assert printed(acme) == ("acme", "Secure Source Code Review Report", "Confidential")
    assert "Operator" not in client.get(f"{API}/settings", headers=in_acme).text

    assert client.put(f"{API}/settings", json=ours, headers=in_acme).status_code == 403
    before = state.reports_changed_at(None, None)
    url = f"{API}/settings/report"
    assert client.put(url, json={"report_title": "  "}, headers=in_acme).status_code == 422
    saved = client.put(url, json={"report_title": "Acme review"}, headers=in_acme)
    assert saved.json()["org_name"] == "acme"
    assert printed(acme) == ("acme", "Acme review", "Confidential")
    assert printed(None) == tuple(ours.values())
    # Whichever organisation is acted in, each keeps its own name in the list to choose from.
    assert _member(client, admin, acme, client.get(f"{API}/me", headers=admin).json()["id"],
                   "admin") == 200  # fmt: skip
    for headers in (admin, _in(admin, acme)):
        listed = client.get(f"{API}/auth/me", headers=headers).json()["organisations"]
        assert {item["name"] for item in listed} == {"Operator Ltd", "acme"}
    # Acme's rendered files are out of date now, the operator's are not.
    assert state.reports_changed_at(None, acme) is not None
    assert state.reports_changed_at(None, None) == before
    assert client.put(url, json={"org_name": ""}, headers=admin).status_code == 200
    assert printed(None) == (None, *tuple(ours.values())[1:])
    # An empty name means nobody, also when the configuration of the server names its operator.
    assert client.put(url, json={"org_name": ""}, headers=in_acme).status_code == 200
    configured = Settings.model_validate({"reporting": {"auditor": "Operator Ltd"}})
    assert state.report_settings(configured, acme).reporting.auditor is None
    assert state.report_settings(configured, None).reporting.auditor == "Operator Ltd"


def test_reports_an_older_release_rendered_for_another_organisation_are_out_of_date(
    tmp_path: Path,
) -> None:
    with TestClient(create_app(_config(tmp_path))) as client:
        acme = _org(client, _login(client, "admin", ADMIN), "acme")
        assert client.app.state.server.reports_changed_at(None, acme) is None  # type: ignore[attr-defined]
    with TestClient(create_app(_config(tmp_path))) as client:
        state = client.app.state.server  # type: ignore[attr-defined]
        first = state.reports_changed_at(None, acme)
        assert first is not None and state.reports_changed_at(None, None) is None
    with TestClient(create_app(_config(tmp_path))) as client:
        assert client.app.state.server.reports_changed_at(None, acme) == first  # type: ignore[attr-defined]
