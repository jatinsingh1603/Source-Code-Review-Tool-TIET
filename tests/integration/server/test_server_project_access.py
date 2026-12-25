"""A restricted project is there for its members, administrators and auditors only (ADR-0042).

``tests/security/test_server_authz.py`` calls every route about a project as a colleague who is no
member; these tests cover who decides, and what follows for memberships and assignments.
"""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.db.models import FindingRow, ProjectMember, ScanRow
from tests.integration.server.test_server_organisations import (
    API,
    Headers,
    _account,
    _config,
    _in,
    _login,
    _member,
    _org,
)
from tests.support.server import ADMIN_PASSWORD as ADMIN


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(_config(tmp_path))) as test_client:
        yield test_client


def _project(client: TestClient, by: Headers, **more: object) -> str:
    body = {"name": "p", "source": {"type": "upload"}, **more}
    response = client.post(f"{API}/projects", json=body, headers=by)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _seen(client: TestClient, by: Headers, project: str) -> bool:
    listed = project in str(client.get(f"{API}/projects", headers=by).text)
    status = client.get(f"{API}/projects/{project}", headers=by).status_code
    assert (status == 200) is listed and status in {200, 404}
    return bool(listed)


def test_an_administrator_decides_who_sees_a_restricted_project(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    ids = {role: _account(client, admin, role, role) for role in ("viewer", "auditor")}
    viewer, auditor = _login(client, "viewer"), _login(client, "auditor")
    project = _project(client, admin)
    assert _seen(client, viewer, project)
    url = f"{API}/projects/{project}"
    closed = client.put(f"{url}/access", json={"restricted": True}, headers=admin)
    assert closed.json() == {"restricted": True, "members": []}
    assert not _seen(client, viewer, project)
    assert _seen(client, auditor, project) and _seen(client, admin, project)
    added = client.put(f"{url}/members/{ids['viewer']}", headers=admin).json()["members"]
    assert [each["username"] for each in added] == ["viewer"]
    assert _seen(client, viewer, project)
    assert client.delete(f"{url}/members/{ids['viewer']}", headers=admin).status_code == 200
    assert not _seen(client, viewer, project)
    assert client.delete(f"{url}/members/{ids['viewer']}", headers=admin).status_code == 404
    client.put(f"{url}/access", json={"restricted": False}, headers=admin)
    assert _seen(client, viewer, project)


def test_a_developer_can_make_a_restricted_project_but_not_restrict_one(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    for name in ("asha", "bela"):
        _account(client, admin, name, "admin")  # may create projects
    asha, bela = _login(client, "asha"), _login(client, "bela")
    mine = _project(client, asha, restricted=True)
    members = client.get(f"{API}/projects/{mine}/members", headers=bela).json()["members"]
    assert [each["username"] for each in members] == ["asha"]
    _account(client, admin, "dev", "developer")
    dev = _login(client, "dev")
    assert not _seen(client, dev, mine)
    theirs = _project(client, dev, restricted=True)
    _account(client, admin, "dina", "developer")
    assert _seen(client, dev, theirs) and not _seen(client, _login(client, "dina"), theirs)
    shared = _project(client, admin)
    for method, path in (("PUT", "access"), ("PUT", "members/x"), ("DELETE", "members/x")):
        refused = client.request(method, f"{API}/projects/{shared}/{path}", headers=dev,
                                 json={"restricted": True})  # fmt: skip
        assert refused.status_code == 403


def test_only_somebody_of_the_organisation_becomes_a_member(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    lead = _account(client, admin, "lead", "viewer")
    assert _member(client, admin, acme, lead, "admin") == 200
    in_acme = _in(_login(client, "lead"), acme)
    outsider = _account(client, admin, "outsider")
    project = _project(client, in_acme)
    url = f"{API}/projects/{project}/members"
    assert client.put(f"{url}/{outsider}", headers=in_acme).status_code == 404
    assert client.put(f"{url}/none-such", headers=in_acme).status_code == 404


def test_leaving_the_organisation_ends_the_membership(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    acme = _org(client, admin, "acme")
    in_acme = _in(admin, acme)
    here, there = _project(client, admin), _project(client, in_acme)
    user = _account(client, admin, "asha")
    assert _member(client, admin, acme, user, "viewer") == 200
    for project, by in ((here, admin), (there, in_acme)):
        url = f"{API}/projects/{project}/members/{user}"
        assert client.put(url, headers=by).status_code == 200
    gone = client.delete(f"{API}/orgs/{acme}/members/{user}", headers=admin)
    assert gone.status_code == 200, gone.text
    with client.app.state.server.db.transaction() as session:  # type: ignore[attr-defined]
        assert session.get(ProjectMember, (there, user)) is None
        assert session.get(ProjectMember, (here, user)) is not None


def test_a_finding_goes_only_to_somebody_who_sees_its_project(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN)
    dev = _account(client, admin, "dev", "developer")
    project = _project(client, admin, restricted=True)
    with client.app.state.server.db.transaction() as session:  # type: ignore[attr-defined]
        session.add(ScanRow(id="scn_1", project_id=project, status="completed"))
        session.flush()
        session.add(FindingRow(id="fnd_1", scan_id="scn_1", title="t", severity="high",
                               severity_rank=4, path="a.py", line=1, engine="rules",
                               fingerprint="f", data={}))  # fmt: skip

    def one() -> Any:
        return client.patch(f"{API}/findings/fnd_1", json={"assignee": "dev"}, headers=admin)

    many = client.post(f"{API}/findings/bulk", json={"ids": ["fnd_1"], "assignee": "dev"},
                       headers=admin)  # fmt: skip
    for refused in (one(), many):
        assert refused.status_code == 400, refused.text
        assert refused.json()["error"]["code"] == "assignee_not_in_project"
    client.put(f"{API}/projects/{project}/members/{dev}", headers=admin)
    assert one().status_code == 200
