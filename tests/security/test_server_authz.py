"""The authorisation matrix of the server, checked against the code and executed (#273, #290).

``authz_matrix.yaml`` names every route, the permission it needs and whose data it touches. These
tests fail when a route is missing from it, when its guard asks for something else, when a role
gets more or less than the matrix says, and when an administrator of one organisation reads or
changes anything of another. The other organisation (the victim) is seeded with one row of every
kind whose every visible string carries a marker, so a leak through any field shows.
"""

import copy
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Final

import pytest
import yaml

pytest.importorskip("fastapi")

from fastapi import APIRouter, FastAPI, WebSocket
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.routing import Mount, Route, WebSocketRoute

from codekavach.privacy.protect.register import register_values
from codekavach.privacy.pseudonymise.generator import PseudonymKind
from codekavach.privacy.pseudonymise.mapping import MappingBatch, MappingEntry
from codekavach.privacy.vault.keys import KeySource, SecretBytes
from codekavach.privacy.vault.lifecycle import confirmation_token
from codekavach.privacy.vault.salt import vault_path
from codekavach.privacy.vault.store import Vault
from codekavach.server import audit, protected
from codekavach.server.app import create_app
from codekavach.server.auth.passwords import hash_password
from codekavach.server.auth.tokens import issue_api_token, issue_token
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import (
    FindingEvent,
    FindingRow,
    Membership,
    Project,
    ProjectMember,
    ProviderCheck,
    SavedView,
    ScanRow,
    SettingRow,
    TeamDecisionRow,
    Tenant,
    User,
    utcnow,
)
from codekavach.server.db.secrets import store_provider_key
from codekavach.server.db.tenancy import (
    DEFAULT_TENANT,
    TenantId,
    add_member,
    bootstrap_tenant,
    ensure_default_tenant,
)
from codekavach.server.rbac import SERVER_PERMISSIONS, Permission, Role, held
from codekavach.server.results import ScanPaths
from codekavach.server.state import SETTINGS_KEY, ServerState
from tests.support.postgres import database_marks, fresh_database
from tests.unit.server.test_route_permissions import _api_routes, _guard

pytestmark = [pytest.mark.security, *database_marks()]

MATRIX: Final[dict[str, Any]] = yaml.safe_load(
    (Path(__file__).parent / "authz_matrix.yaml").read_text(encoding="utf-8")
)
TENANT_HEADER: Final = "X-CodeKavach-Tenant"
SECRET: Final = "victim-password-1"  # pragma: allowlist secret
_HASH: Final = hash_password(SECRET)


@dataclass(frozen=True)
class Rule:
    """One line of the matrix."""

    route: str
    scope: str
    permission: str | None  # None: public
    probes: tuple[dict[str, Any], ...] = ()

    @property
    def method(self) -> str:
        return self.route.split(" ", 1)[0]

    @property
    def path(self) -> str:
        return self.route.split(" ", 1)[1]


def _rules() -> list[Rule]:
    rules = [Rule(route, "public", None) for route in MATRIX["public"]]
    rules += [Rule(route, "self", "self") for route in MATRIX["self"]]
    rules += [Rule(route, "server", needs) for route, needs in MATRIX["server"].items()]
    rules += [
        Rule(route, "operator", "settings:write", ({"body": body},))
        for route, body in MATRIX["operator"].items()
    ]
    rules += [
        Rule(route, "tenant", entry["permission"], tuple(entry.get("probes") or ({},)))
        for route, entry in MATRIX["tenant"].items()
    ]
    return rules


RULES: Final = _rules()
GUARDED: Final = [rule for rule in RULES if rule.scope != "public"]
TENANT_PROBES: Final = {
    f"{rule.route}#{index}": (rule, probe)
    for rule in RULES
    if rule.scope == "tenant"
    for index, probe in enumerate(rule.probes)
}


@dataclass
class Caller:
    """A signed-in account and the organisation it acts in."""

    headers: dict[str, str]
    tenant: str
    ids: dict[str, str] = field(default_factory=dict)


@dataclass
class Server:
    """The application under test with its organisations and callers."""

    client: TestClient
    state: ServerState
    callers: dict[str, Caller]
    victims: dict[str, dict[str, str]]


def _user(session: Session, name: str, **memberships: str) -> User:
    user = User(id=f"usr_{name}", username=name, full_name=name, role="viewer",
                password_hash=_HASH)  # fmt: skip
    session.add(user)
    session.flush()
    for tenant, role in memberships.items():
        add_member(session, TenantId(tenant), user.id, role)
    return user


def _vault(state_dir: Path) -> str:
    entry = MappingEntry("fn_1", "transfer_funds", PseudonymKind("fn"), "mod", None)
    with Vault(vault_path(state_dir), KeySource.EPHEMERAL, SecretBytes(b"\x11" * 32)) as vault:
        vault.put(MappingBatch("scan", (entry,)))
    return confirmation_token(state_dir)


def _seed(state: ServerState, session: Session, tenant: str, mark: str) -> dict[str, str]:
    """One row of every kind for ``tenant``; the default one's as older releases wrote them."""
    column = None if tenant == DEFAULT_TENANT else tenant
    admin = _user(session, f"{mark}-admin", **{tenant: "admin"})
    member = _user(session, f"shared-{tenant[-2:]}", **{tenant: "admin", "tenant_acme": "viewer"})
    now = utcnow()
    session.add(Project(id=f"prj_{mark}", name=f"{mark} project", source_type="upload",
                        description=f"{mark} description", tenant_id=column))  # fmt: skip
    session.flush()
    ids = {"mark": mark, "org": tenant, "user": admin.id, "member": member.id,
           "project": f"prj_{mark}", "scan": f"scn_{mark}", "finding": f"fnd_{mark}",
           "view": f"view_{mark}", "token": f"tok_{mark}", "provider": f"prov-{mark}",
           "check": f"chk_{mark}", "decision": f"dec_{mark}"}  # fmt: skip
    workspace = state.config.scans_dir / ids["scan"]
    paths = ScanPaths(workspace)
    paths.source.mkdir(parents=True)
    (paths.source / "app.py").write_text(f"# {mark}\n", encoding="utf-8")
    paths.reports.mkdir()
    (paths.reports / "report.html").write_text(mark, encoding="utf-8")
    usage = [{"provider": ids["provider"], "model": mark, "month": "2026-12", "requests": 3}]
    (workspace / "usage.json").write_text(json.dumps(usage), encoding="utf-8")
    ids["vault_token"] = _vault(paths.state_dir)
    session.add(ScanRow(
        id=ids["scan"], project_id=ids["project"], tenant_id=column, status="completed",
        started_at=now, finished_at=now, workspace=str(workspace), core_scan_id=f"core_{mark}",
        provider=ids["provider"], counts={"high": 1}, files=1, lines=1, languages=["python"],
        privacy={"chain_ok": True, "blocked": 0, "payloads": 1, "sent": 1, "bytes_sent": 1},
        created_by=admin.id,
    ))  # fmt: skip
    session.flush()
    session.add(FindingRow(
        id=ids["finding"], scan_id=ids["scan"], tenant_id=column, title=f"{mark} title",
        severity="high", severity_rank=4, cwe="CWE-89", path=f"src/{mark}.py", line=1,
        engine="rules", fingerprint=f"fp-{mark}", data={"created_at": now.isoformat()},
    ))  # fmt: skip
    session.flush()
    for assignee in (admin.username, "eve", "solo", "operator"):
        session.add(FindingEvent(finding_id=ids["finding"], actor=admin.username,
                                 action="assign", assignee=assignee))  # fmt: skip
    session.add(FindingEvent(finding_id=ids["finding"], actor=admin.username, action="status",
                             from_status="open", to_status="fixed"))  # fmt: skip
    session.add(TeamDecisionRow(
        id=ids["decision"], project_id=ids["project"], tenant_id=column, finding_id=ids["finding"],
        finding_rule=f"{mark}.rule", kind="finding", reason="wrong_rule", note=f"{mark} note",
        cwe=89, fingerprint=f"ckfp1:{7:032x}", author_id=member.id, author=member.username,
        expires_on=now.date() + timedelta(days=30),
    ))  # fmt: skip
    session.add(SavedView(id=ids["view"], user_id=admin.id, name=mark, filters={}))
    org = ensure_default_tenant(session) if column is None else session.get_one(Tenant, tenant)
    org.name = mark
    issue_api_token(session, admin, token_id=ids["token"], name=mark, ttl_days=None)
    if column is None:  # what the reports of the default organisation print
        session.merge(SettingRow(key=SETTINGS_KEY, value={"org_name": mark}))
    store_provider_key(session, tenant=org, provider_id=ids["provider"], api_key="sk-victim-key",
                       server_key=state.server_key())  # fmt: skip
    session.flush()
    project = session.get_one(Project, ids["project"])
    protection = protected.read(session, state, project)
    entry = register_values([(1, f"value-of-{mark}")], key=protection.key, label=mark).entry
    protected.write(project, protection, protection.store.adding(entry))
    ids["protected"] = entry.id
    # A provider this organisation alone can use, because it alone saved a key for it.
    store_provider_key(session, tenant=org, provider_id="gemini", api_key="sk-victim-key",
                       server_key=state.server_key(), model=mark)  # fmt: skip
    session.add(ProviderCheck(id=ids["check"], tenant_id=org.id, provider_id="gemini", ok=True,
                              kind="health", result={"model": mark}, ledger_id=f"probe_{mark}",
                              actor=admin.username))  # fmt: skip
    state.hub.log(ids["scan"]).append("log", {"level": "info", "message": mark})
    audit.record(state.db, actor=admin.username, action="project.create",
                 resource=ids["project"], tenant_id=column)  # fmt: skip
    return ids


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Server]:
    """The server on SQLite, or on PostgreSQL with row-level security when one is offered."""
    with fresh_database() as url:
        config = ServerConfig(data_dir=tmp_path_factory.mktemp("authz"), ui_dir=None, workers=1,
                              sample_dir=None, api_requests_per_minute=0, database_url=url,
                              row_level_security=url is not None)  # fmt: skip
        yield from _served_with(config)


def _served_with(config: ServerConfig) -> Iterator[Server]:
    with TestClient(create_app(config), follow_redirects=False) as client:
        state: ServerState = client.app.state.server  # type: ignore[attr-defined]
        with state.db.transaction() as session:
            bootstrap_tenant(session, name="Acme", slug="acme", tenant_id="tenant_acme")
            bootstrap_tenant(session, name="northwind", slug="northwind", tenant_id="tenant_nw")
            victims = {
                "northwind": _seed(state, session, "tenant_nw", "northwind"),
                "homestead": _seed(state, session, DEFAULT_TENANT, "homestead"),
            }
            default = DEFAULT_TENANT
            accounts = {
                # The account of the audit's reproduction: a viewer who administers only Acme.
                "eve": (_user(session, "eve", tenant_acme="admin", **{default: "viewer"}),
                        "tenant_acme", True),
                "solo": (_user(session, "solo", tenant_acme="admin"), "tenant_acme", False),
                "operator": (_user(session, "operator", **{default: "admin"}), default, False),
            }  # fmt: skip
            for role in Role:
                for tenant in (default, "tenant_acme"):
                    name = f"{role}-{'default' if tenant == default else 'acme'}"
                    accounts[name] = (_user(session, name, **{tenant: role}), tenant, False)
            for mark, tenant in (("northwind", "tenant_nw"), ("homestead", default)):
                owner = session.get(User, victims[mark]["user"])
                assert owner is not None
                accounts[mark] = (owner, tenant, False)
            callers = {}
            for name, (user, tenant, header) in accounts.items():
                headers = {"Authorization": f"Bearer {issue_token(session, user, 3600)}"}
                if header:
                    headers[TENANT_HEADER] = tenant
                callers[name] = Caller(headers, tenant)
            for name in ("eve", "solo", "operator"):
                mine = f"scn_own_{name}"
                tenant = callers[name].tenant
                session.add(Project(id=f"prj_own_{name}", name="own", source_type="upload",
                                    tenant_id=tenant))  # fmt: skip
                session.flush()
                session.add(
                    ScanRow(
                        id=mine,
                        project_id=f"prj_own_{name}",
                        tenant_id=tenant,
                        status="completed",
                        finished_at=utcnow() - timedelta(days=1),
                    )
                )
                callers[name].ids = {"own_scan": mine, "own_org": tenant}
        audit.flush(state.db)
        yield Server(client, state, callers, victims)


# --- the matrix is complete and matches the code -------------------------------------------


def _served(app: Any) -> dict[str, str | None]:
    """Every route of the application with the permission its guard asks for."""
    found: dict[str, str | None] = {}
    for path, route in _api_routes(app.routes):
        for method in (route.methods or set()) - {"HEAD", "OPTIONS"}:
            found[f"{method} {path}"] = _guard(route)
    for route in app.routes:
        if isinstance(route, Mount):
            found[f"MOUNT {route.path}"] = None
        elif type(route) is Route:
            for method in (route.methods or set()) - {"HEAD", "OPTIONS"}:
                found[f"{method} {route.path}"] = None
    # A web socket carries no method and no guard this walk could read, so it is never skipped.
    for path in _sockets(app.routes):
        found[f"WEBSOCKET {path}"] = None
    return found


def _sockets(routes: Any) -> Iterator[str]:
    for route in routes:
        if isinstance(route, WebSocketRoute):
            yield route.path
        inner = getattr(route, "original_router", None)
        if inner is not None:
            yield from _sockets(inner.routes)


def unclassified(served: dict[str, str | None], rules: list[Rule]) -> tuple[set[str], set[str]]:
    """Routes the matrix lacks, and matrix lines without a route."""
    listed = {rule.route for rule in rules}
    return set(served) - listed, listed - set(served)


def test_every_route_is_classified_and_every_line_has_a_route(server: Server) -> None:
    served = _served(server.client.app)
    assert len(served) > 100  # the walk saw the application
    missing, stale = unclassified(served, RULES)
    assert not missing, f"add these routes to authz_matrix.yaml: {sorted(missing)}"
    assert not stale, f"authz_matrix.yaml lists routes that are gone: {sorted(stale)}"
    assert len(RULES) == len({rule.route for rule in RULES}), "a route is listed twice"


def test_a_new_route_without_a_line_fails_the_check(server: Server) -> None:
    served = {**_served(server.client.app), "GET /api/v1/brand-new": "read"}
    assert unclassified(served, RULES) == ({"GET /api/v1/brand-new"}, set())
    fewer = [rule for rule in RULES if rule.route != "GET /api/v1/users"]
    assert unclassified(_served(server.client.app), fewer)[0] == {"GET /api/v1/users"}


def test_a_web_socket_cannot_be_added_unseen() -> None:
    router = APIRouter(prefix="/api/v1")

    @router.websocket("/live")
    async def live(_socket: WebSocket) -> None:
        """Never called."""

    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.include_router(router)
    assert set(_served(app)) == {"WEBSOCKET /api/v1/live"}


def test_the_guard_of_each_route_asks_for_the_permission_listed(server: Server) -> None:
    served = _served(server.client.app)
    wrong = {rule.route: served[rule.route] for rule in RULES
             if served[rule.route] != rule.permission}  # fmt: skip
    assert wrong == {}


def test_only_operator_routes_need_a_permission_over_the_server() -> None:
    server_wide = {str(item) for item in SERVER_PERMISSIONS}
    for rule in RULES:
        assert (rule.permission in server_wide) == (rule.scope == "operator"), rule.route


# --- roles ----------------------------------------------------------------------------------


def _unknown(path: str) -> str:
    """``path`` with parameters that name nothing."""
    return re.sub(r"\{(\w+)(:\w+)?\}", lambda m: {"seq": "1"}.get(m[1], "none-such"), path)


@pytest.mark.parametrize("rule", GUARDED, ids=lambda rule: rule.route)
def test_each_role_gets_what_the_matrix_says(server: Server, rule: Rule) -> None:
    """Refusals come before the body or the row is looked at; the rest is not a refusal."""
    url = _unknown(rule.path)
    assert server.client.request(rule.method, url).status_code == 401
    for name, caller in server.callers.items():
        role, _, where = name.partition("-")
        if where not in {"default", "acme"}:
            continue
        headers = dict(caller.headers)
        if rule.path.endswith("/logout"):
            with server.state.db.transaction() as session:
                user = session.get(User, f"usr_{name}")
                assert user is not None
                headers = {"Authorization": f"Bearer {issue_token(session, user, 60)}"}
        status = server.client.request(rule.method, url, headers=headers).status_code
        allowed = rule.permission == "self" or Permission(str(rule.permission)) in held(
            role, server_tenant=where == "default"
        )
        assert (status not in {401, 403}) is allowed, f"{name}: {status}"


@pytest.mark.parametrize("rule", [r for r in RULES if r.scope == "public"], ids=lambda r: r.route)
def test_public_routes_answer_without_a_token_and_name_nobody(server: Server, rule: Rule) -> None:
    if rule.method == "MOUNT":
        return
    response = server.client.request(rule.method, _unknown(rule.path))
    assert response.status_code not in {401, 403}
    assert not re.search("northwind|homestead|acme", response.text, re.IGNORECASE)


# --- organisations --------------------------------------------------------------------------

TABLES: Final = ("tenants", "users", "memberships", "project_members", "api_tokens",
                 "session_tokens", "projects", "scans", "findings", "finding_events",
                 "team_decisions", "saved_views", "report_artefacts", "provider_configs",
                 "provider_checks", "settings", "jobs")  # fmt: skip


def _rows(server: Server) -> dict[str, list[str]]:
    with server.state.db.transaction() as session:
        return {
            table: sorted(repr(tuple(row)) for row in session.execute(text(f"SELECT * FROM {table}")))  # noqa: E501, S608 - fixed names
            for table in TABLES
        }  # fmt: skip


def _files(server: Server, ids: dict[str, str]) -> dict[str, int]:
    root = server.state.config.scans_dir / ids["scan"]
    return {
        str(path.relative_to(root)): path.stat().st_size
        for path in root.rglob("*")
        if path.is_file() and not path.name.endswith(("-wal", "-shm"))
    }


def _fill(value: Any, ids: dict[str, str]) -> Any:
    if isinstance(value, str):
        return re.sub(r"\{(\w+)\}", lambda m: ids.get(m[1], m[0]), value)
    if isinstance(value, dict):
        return {key: _fill(item, ids) for key, item in value.items()}
    if isinstance(value, list):
        return [_fill(item, ids) for item in value]
    return value


def _request(server: Server, caller: Caller, rule: Rule, probe: dict[str, Any],
             ids: dict[str, str]) -> Any:  # fmt: skip
    path = {"project_id": "{project}", "scan_id": "{scan}", "finding_id": "{finding}",
            "user_id": "{user}", "token_id": "{token}", "view_id": "{view}",
            "tenant_id": "{org}", "provider_id": "{provider}", "seq": "1", "fmt": "html",
            "tool": "semgrep", "check_id": "{check}", "entry_id": "{protected}",
            "decision_id": "{decision}",
            **(probe.get("path") or {})}  # fmt: skip
    url = _fill(re.sub(r"\{(\w+)\}", lambda m: str(path[m[1]]), rule.path), ids)
    options: dict[str, Any] = {"params": _fill(probe.get("query") or {}, ids)}
    if probe.get("body") is not None:
        options["json"] = _fill(copy.deepcopy(probe["body"]), ids)
    if probe.get("upload"):
        options["files"] = {"file": ("src.zip", b"PK\x05\x06" + bytes(18), "application/zip")}
    return server.client.request(rule.method, url, headers=caller.headers, **options)


def _expects_refusal(rule: Rule, probe: dict[str, Any]) -> bool:
    return str(probe.get("expect", "refused" if "{" in rule.path else "own")) == "refused"


ATTACKS: Final = [("eve", "northwind"), ("eve", "homestead"), ("solo", "northwind"),
                  ("solo", "homestead"), ("operator", "northwind")]  # fmt: skip


SHOWN: Final = [
    name
    for name, (rule, probe) in TENANT_PROBES.items()
    if not _expects_refusal(rule, probe) and probe.get("victim_sees", True)
]


@pytest.mark.parametrize(("attacker", "victim"), ATTACKS)
@pytest.mark.parametrize("name", TENANT_PROBES)
def test_another_organisations_rows_are_neither_shown_nor_changed(
    server: Server, name: str, attacker: str, victim: str
) -> None:
    rule, probe = TENANT_PROBES[name]
    if probe.get("operator") and attacker == "operator":
        return  # a server operator administers every organisation's accounts, by design
    if probe.get("members_see") and (attacker, victim) == ("eve", "homestead"):
        return  # eve belongs to that organisation as well, as a viewer
    caller, ids = server.callers[attacker], server.victims[victim]
    case = f"case{ATTACKS.index((attacker, victim))}"
    before, files = _rows(server), _files(server, ids)
    response = _request(server, caller, rule, probe, {**ids, **caller.ids, "case": case})
    if _expects_refusal(rule, probe):
        assert response.status_code in {403, 404}, response.text
        assert _rows(server) == before
    else:
        assert 200 <= response.status_code < 300, response.text
    marker = re.compile(ids["mark"], re.IGNORECASE)
    assert not marker.search(response.text), response.text[:500]
    changed = [
        row for table, rows in _rows(server).items() for row in set(rows) ^ set(before[table])
    ]
    assert not [row for row in changed if marker.search(row)]
    assert _files(server, ids) == files


@pytest.mark.parametrize("victim", ["northwind", "homestead"])
@pytest.mark.parametrize("name", SHOWN)
def test_the_owner_does_see_the_rows_the_others_do_not(
    server: Server, name: str, victim: str
) -> None:
    """Without this a list that is always empty would pass the check above."""
    rule, probe = TENANT_PROBES[name]
    ids = server.victims[victim]
    response = _request(server, server.callers[victim], rule, probe, {**ids, "case": victim})
    assert response.status_code == 200, response.text
    assert ids["mark"] in response.text


@pytest.mark.parametrize("attacker", ["eve", "solo", "northwind"])
@pytest.mark.parametrize("rule", [r for r in RULES if r.scope == "operator"], ids=lambda r: r.route)
def test_another_organisations_admin_never_acts_on_the_server(
    server: Server, rule: Rule, attacker: str
) -> None:
    before = _rows(server)
    policy = server.state.config.data_dir / "codekavach.policy.toml"
    response = _request(server, server.callers[attacker], rule, rule.probes[0], {})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "operator_required"
    assert _rows(server) == before and not policy.exists()


@pytest.mark.parametrize("rule", [r for r in RULES if r.scope == "server"], ids=lambda r: r.route)
def test_server_wide_answers_name_no_organisation(server: Server, rule: Rule) -> None:
    caller = server.callers["solo"]
    response = server.client.request(rule.method, _unknown(rule.path), headers=caller.headers)
    assert response.status_code not in {401, 403}
    assert not re.search("northwind|homestead|requested_by|provider_key_refs", response.text)


# --- restricted projects ---------------------------------------------------------------------

ABOUT_A_PROJECT: Final = [
    name
    for name, (rule, probe) in TENANT_PROBES.items()
    if rule.permission != "users:admin" and "/views/" not in rule.path
    and "{view}" not in str(probe) and "/orgs/" not in rule.path
    and "{check_id}" not in rule.path
]  # fmt: skip
"""Every probe but those of accounts, saved views and provider checks: no project holds them."""


@pytest.fixture
def restricted(server: Server) -> Iterator[Server]:
    """Northwind's project shown to its members only; two more people work there."""
    with server.state.db.transaction() as session:
        session.get_one(Project, "prj_northwind").restricted = True
        for role in ("viewer", "developer"):
            if session.get(User, f"usr_nw-{role}") is None:
                user = _user(session, f"nw-{role}", tenant_nw=role)
                headers = {"Authorization": f"Bearer {issue_token(session, user, 3600)}"}
                server.callers[f"nw-{role}"] = Caller(headers, "tenant_nw", {})
    yield server
    with server.state.db.transaction() as session:
        session.get_one(Project, "prj_northwind").restricted = False


@pytest.mark.parametrize("role", ["viewer", "developer"])
@pytest.mark.parametrize("name", ABOUT_A_PROJECT)
def test_a_restricted_project_does_not_exist_for_a_colleague(
    restricted: Server, name: str, role: str
) -> None:
    server, (rule, probe) = restricted, TENANT_PROBES[name]
    ids = server.victims["northwind"]
    before, files = _rows(server), _files(server, ids)
    response = _request(server, server.callers[f"nw-{role}"], rule, probe,
                        {**ids, "own_scan": ids["scan"], "case": f"nw-{role}"})  # fmt: skip
    if _expects_refusal(rule, probe):
        # 403 is the role's own limit, the same for every project; otherwise there is nothing.
        may = Permission(str(rule.permission)) in held(role) and not probe.get("operator")
        limit = 404 if may else 403
        assert response.status_code == limit, response.text
        assert _rows(server) == before
    # The organisation is called northwind too, so its name alone is no trace of the project.
    traces = [ids[key] for key in ("project", "scan", "finding")]
    traces += ["northwind project", "northwind title", "src/northwind.py", "prov-northwind"]
    assert not [trace for trace in traces if trace in response.text], response.text[:500]
    assert _files(server, ids) == files


@pytest.mark.parametrize("name", [n for n in ABOUT_A_PROJECT if n in SHOWN])
def test_an_auditor_and_a_member_go_on_seeing_a_restricted_project(
    restricted: Server, name: str
) -> None:
    server, (rule, probe) = restricted, TENANT_PROBES[name]
    ids = server.victims["northwind"]
    if Permission(str(rule.permission)) not in held("developer"):
        return
    with server.state.db.transaction() as session:
        session.add(ProjectMember(project_id=ids["project"], user_id="usr_nw-developer"))
    try:
        response = _request(server, server.callers["nw-developer"], rule, probe, ids)
        owner = _request(server, server.callers["northwind"], rule, probe, ids)
        assert (response.status_code, "northwind" in response.text) == (200, True)
        assert "northwind" in owner.text
    finally:
        with server.state.db.transaction() as session:
            session.delete(session.get_one(ProjectMember, (ids["project"], "usr_nw-developer")))


def test_the_seed_reaches_both_organisations(server: Server) -> None:
    with server.state.db.transaction() as session:
        for ids in server.victims.values():
            assert session.get(Membership, (ids["org"], ids["user"])) is not None
            assert session.get(Membership, ("tenant_acme", ids["member"])) is not None
