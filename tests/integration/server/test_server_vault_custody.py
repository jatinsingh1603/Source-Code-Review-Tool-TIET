"""Who holds the vault key of an organisation's scans, and what the server can open (#273).

``tenant_passphrase``: a scan without the passphrase is refused, and what it sealed opens with that
passphrase only, not with the server's. ``external_kms``: the key is the organisation's own in the
operator's key-management service. ``operator`` with a reference: a passphrase of its own.
"""

import base64
import io
import json
import re
import textwrap
import zipfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.config import Settings, keys
from codekavach.config.errors import SecretResolutionError
from codekavach.privacy.vault import kms as kms_module
from codekavach.privacy.vault.kms import KmsKeySource
from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import ScanRow, Tenant
from codekavach.server.results import ScanPaths, scan_env
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"
SECRET = "chosen by the client: p\u00e4ssw\u00f6rd \u20b9"  # pragma: allowlist secret
OTHER = "a different passphrase of twelve"  # pragma: allowlist secret
Headers = dict[str, str]


def _config(data: Path, **changes: Any) -> ServerConfig:
    return ServerConfig(data_dir=data, ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
                        force_password_change=False, seed=False,
                        login_attempts_per_minute=1000, **changes)  # fmt: skip


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(_config(tmp_path / "data"))) as test_client:
        yield test_client


def _state(client: TestClient) -> Any:
    return client.app.state.server  # type: ignore[attr-defined]


def _admin(client: TestClient) -> Headers:
    body = {"username": "admin", "password": ADMIN_PASSWORD}
    token = client.post(f"{API}/auth/login", json=body).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def _org(client: TestClient, admin: Headers, slug: str, **vault: Any) -> Any:
    return client.post(f"{API}/orgs", json={"name": slug, "slug": slug, **vault}, headers=admin)


def _in(admin: Headers, org: Any) -> Headers:
    assert org.status_code == 201, org.text
    return {**admin, "X-CodeKavach-Tenant": org.json()["id"]}


def _with(headers: Headers, passphrase: str) -> Headers:
    encoded = base64.b64encode(passphrase.encode()).decode()
    return {**headers, "X-CodeKavach-Vault-Passphrase": encoded}


def _project(client: TestClient, by: Headers) -> str:
    code = """
    from flask import Flask, request

    app = Flask(__name__)


    @app.route("/run")
    def quarterly_ledger_export():
        requested_statement = request.args.get("name")
        return str(eval(requested_statement))
    """
    body = {"name": "Reports", "source": {"type": "upload"}}
    project = str(client.post(f"{API}/projects", json=body, headers=by).json()["id"])
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("app.py", textwrap.dedent(code))
    files = {"file": ("reports.zip", bundle.getvalue(), "application/zip")}
    sent = client.post(f"{API}/projects/{project}/upload", files=files, headers=by)
    assert sent.status_code < 300, sent.text
    return project


def _start(client: TestClient, by: Headers, project: str) -> Any:
    body = {"privacy_level": "L3", "provider": "mock", "send": True}
    return client.post(f"{API}/projects/{project}/scans", json=body, headers=by)


def _finished(client: TestClient, by: Headers, started: Any) -> str:
    assert started.status_code == 201, started.text
    scan_id = str(started.json()["id"])
    _state(client).runner.wait(scan_id, timeout=100)
    row = client.get(f"{API}/scans/{scan_id}", headers=by).json()
    assert row["status"] == "completed", row
    return scan_id


def _paths(client: TestClient, scan_id: str) -> ScanPaths:
    with _state(client).db.transaction() as session:
        return ScanPaths(Path(str(session.get(ScanRow, scan_id).workspace)))


def _payload_seq(client: TestClient, by: Headers, scan_id: str) -> int:
    entries = client.get(f"{API}/scans/{scan_id}/ledger", headers=by).json()["entries"]
    return int(entries[0]["seq"])


def _code(response: Any) -> str:
    return str(response.json()["error"]["code"])


def test_only_the_organisations_passphrase_opens_its_scans(
    client: TestClient, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    admin = _admin(client)
    acme = _in(admin, _org(client, admin, "acme", vault_key_custody="tenant_passphrase"))
    project = _project(client, acme)

    # Without it nothing runs: no scan is even recorded.
    refused = _start(client, acme, project)
    assert refused.status_code == 409 and _code(refused) == "vault_passphrase_required"
    assert _code(_start(client, _with(acme, "short"), project)) == "vault_passphrase_weak"
    malformed = {**acme, "X-CodeKavach-Vault-Passphrase": "not base64!"}
    assert _code(_start(client, malformed, project)) == "vault_passphrase_invalid"
    assert client.get(f"{API}/scans", headers=acme).json() == []

    scan_id = _finished(client, acme, _start(client, _with(acme, SECRET), project))
    seq = _payload_seq(client, acme, scan_id)
    url = f"{API}/scans/{scan_id}/ledger/{seq}"

    # The key on the server does not open it; neither does another passphrase.
    assert _code(client.get(url, headers=acme)) == "vault_passphrase_required"
    assert _code(client.get(url, headers=_with(acme, OTHER))) == "vault_passphrase_wrong"
    opened = client.get(url, headers=_with(acme, SECRET))
    assert opened.status_code == 200 and opened.json()["payload_text"]
    paths = _paths(client, scan_id)
    renamed = re.search(r"def (\w+)\(", opened.json()["payload_text"])
    assert renamed is not None and renamed[1] != "quarterly_ledger_export"
    mentions = [
        str(path.relative_to(paths.workspace))
        for path in paths.workspace.rglob("*")
        if path.is_file() and renamed[1].encode() in path.read_bytes()
    ]
    # The vault lists the made-up names; what each stands for is sealed.
    assert mentions == ["src/.codekavach/vault/vault.db"]
    server = Settings.model_validate(
        {"privacy": {"vault": {"key_source": "passphrase",
                               "passphrase": f"env:{_state(client).passphrase_env}"}}}
    )  # fmt: skip
    info = _vault_info(paths, server)
    assert info.record_count > 0 and info.key_available is False

    for path in ("ledger-verification", "privacy/attestation.json"):
        locked = client.get(f"{API}/scans/{scan_id}/{path}", headers=acme)
        assert _code(locked) == "vault_passphrase_required", path
        done = client.get(f"{API}/scans/{scan_id}/{path}", headers=_with(acme, SECRET))
        assert done.status_code == 200, (path, done.text)

    # Reviewing one finding runs over the same vault, so it needs the passphrase as well.
    found = client.get(f"{API}/scans/{scan_id}/findings", headers=acme).json()
    rows = found["items"] if isinstance(found, dict) else found
    chosen = next(row for row in rows if "eval" in json.dumps(row).lower())
    review = f"{API}/findings/{chosen['id']}/review"
    assert _code(client.post(review, headers=acme)) == "vault_passphrase_required"
    assert _code(client.post(review, headers=_with(acme, OTHER))) == "vault_passphrase_wrong"
    reviewed = client.post(review, headers=_with(acme, SECRET))
    assert reviewed.status_code == 200, reviewed.text

    # What needs no key stays readable, also while the dashboard sends another scan's passphrase.
    for path in ("reports/json", "ledger", "privacy"):
        for headers in (acme, _with(acme, OTHER)):
            read = client.get(f"{API}/scans/{scan_id}/{path}", headers=headers)
            assert read.status_code == 200, (path, read.text)

    for needle in (SECRET.encode(), base64.b64encode(SECRET.encode())):
        kept = [
            p for p in (tmp_path / "data").rglob("*") if p.is_file() and needle in p.read_bytes()
        ]
        assert kept == []
    out, err = capfd.readouterr()
    assert SECRET not in out + err and base64.b64encode(SECRET.encode()).decode() not in out + err
    assert set(keys._held) == {"withheld"}


def test_a_payload_opens_from_the_scan_its_passphrase_fits(client: TestClient) -> None:
    """A scan sealed with the passphrase before the last one does not hide the others."""
    admin = _admin(client)
    acme = _in(admin, _org(client, admin, "acme", vault_key_custody="tenant_passphrase"))
    project = _project(client, acme)
    fits = _finished(client, acme, _start(client, _with(acme, OTHER), project))
    _finished(client, acme, _start(client, _with(acme, SECRET), project))  # newer, looked at first
    body = {"privacy_level": "L2", "provider": "mock", "send": True}
    by = _with(acme, OTHER)
    third = _finished(
        client, acme, client.post(f"{API}/projects/{project}/scans", json=body, headers=by)
    )
    seq = _payload_seq(client, acme, third)
    url = f"{API}/scans/{third}/ledger/{seq}/preview?level=L3"
    preview = client.get(url, headers=by)
    assert preview.status_code == 200, preview.text
    assert preview.json()["source_scan_id"] == fits and preview.json()["payload_text"]
    assert _code(client.get(url, headers=_with(acme, SECRET))) == "vault_passphrase_wrong"
    assert _code(client.get(url, headers=acme)) == "vault_passphrase_required"
    assert client.delete(f"{API}/scans/{fits}", headers=acme).status_code < 300
    gone = client.get(url, headers=by)
    assert _code(gone) == "no_scan_at_level" and "another passphrase" in gone.text


def test_the_organisation_changes_the_passphrase_of_a_scan(client: TestClient) -> None:
    admin = _admin(client)
    acme = _in(admin, _org(client, admin, "acme", vault_key_custody="tenant_passphrase"))
    scan_id = _finished(client, acme, _start(client, _with(acme, SECRET), _project(client, acme)))
    payload = f"{API}/scans/{scan_id}/ledger/{_payload_seq(client, acme, scan_id)}"
    url = f"{API}/vault/{scan_id}/rotate"

    def renew(headers: Headers, passphrase: str) -> Any:
        encoded = base64.b64encode(passphrase.encode()).decode()
        return client.post(url, headers={**headers, "X-CodeKavach-New-Vault-Passphrase": encoded})

    assert _code(client.post(url, headers=acme)) == "vault_passphrase_required"
    assert _code(client.post(url, headers=_with(acme, OTHER))) == "vault_passphrase_wrong"
    assert _code(renew(_with(acme, SECRET), "short")) == "vault_passphrase_weak"
    assert _code(renew(_with(acme, SECRET), SECRET)) == "vault_passphrase_unchanged"
    malformed = {**_with(acme, SECRET), "X-CodeKavach-New-Vault-Passphrase": "not base64!"}
    assert _code(client.post(url, headers=malformed)) == "vault_passphrase_invalid"

    # New keys under the same passphrase, then under another one.
    assert client.post(url, headers=_with(acme, SECRET)).status_code == 200
    assert client.get(payload, headers=_with(acme, SECRET)).json()["payload_text"]
    changed = renew(_with(acme, SECRET), OTHER)
    assert changed.status_code == 200, changed.text
    assert changed.json()["passphrase_changed"] is True
    assert SECRET not in changed.text and OTHER not in changed.text
    assert client.get(payload, headers=_with(acme, OTHER)).json()["payload_text"]
    assert _code(client.get(payload, headers=_with(acme, SECRET))) == "vault_passphrase_wrong"


def _vault_info(paths: ScanPaths, settings: Settings) -> Any:
    from codekavach.privacy.vault.info import vault_info  # noqa: PLC0415

    return vault_info(paths.state_dir, settings=settings)


def test_a_passphrase_is_refused_where_it_could_not_stay_in_memory(tmp_path: Path) -> None:
    config = _config(tmp_path / "data", job_mode="queue")
    with TestClient(create_app(config), raise_server_exceptions=False) as client:
        admin = _admin(client)
        refused = _org(client, admin, "acme", vault_key_custody="tenant_passphrase")
        assert refused.status_code == 400 and _code(refused) == "custody_unavailable"
        acme = _in(admin, _org(client, admin, "acme"))
        with _state(client).db.transaction() as session:  # chosen before the server was changed
            tenant = session.get(Tenant, acme["X-CodeKavach-Tenant"])
            tenant.vault_key_custody = "tenant_passphrase"
        started = _start(client, _with(acme, SECRET), _project(client, acme))
        assert started.status_code == 409 and _code(started) == "vault_key_unavailable"


def test_an_operator_can_keep_a_separate_passphrase_for_one_organisation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ACME_VAULT", OTHER)
    config = _config(tmp_path / "data", vault_key_refs=("env:ACME_VAULT",))
    with TestClient(create_app(config), raise_server_exceptions=False) as client:
        admin = _admin(client)
        assert _code(_org(client, admin, "globex", vault_key_ref="env:PATH")) == (
            "key_ref_not_allowed"
        )
        acme = _in(admin, _org(client, admin, "acme", vault_key_ref="env:ACME_VAULT"))
        scan_id = _finished(client, acme, _start(client, acme, _project(client, acme)))
        url = f"{API}/scans/{scan_id}/ledger/{_payload_seq(client, acme, scan_id)}"
        assert client.get(url, headers=acme).status_code == 200
        monkeypatch.setenv("ACME_VAULT", SECRET)
        assert _code(client.get(url, headers=acme)) == "vault_key_mismatch"

        # Where the operator keeps it is not for the organisation's own administrator to see.
        dev = {"username": "local", "password": ADMIN_PASSWORD, "role": "admin"}
        assert client.post(f"{API}/users", json=dev, headers=acme).status_code == 201
        body = {"username": "local", "password": ADMIN_PASSWORD}
        token = client.post(f"{API}/auth/login", json=body).json()["token"]
        own = client.get(f"{API}/orgs", headers={"Authorization": f"Bearer {token}"})
        assert [row["vault_key_ref"] for row in own.json()] == ["set by the operator"]
        assert "ACME_VAULT" not in own.text
        assert "env:ACME_VAULT" in client.get(f"{API}/orgs", headers=admin).text

        # Without the key nothing could be reviewed: the scan is refused, not run half.
        monkeypatch.delenv("ACME_VAULT")
        refused = _start(client, acme, _project(client, acme))
        assert refused.status_code == 409 and _code(refused) == "vault_key_unavailable"
        assert "ACME_VAULT" not in refused.text


class Service:
    """The transit API in process: one key per name, one credential per organisation."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        key, token = request.url.path.rsplit("/", 1)[-1], request.headers["X-Vault-Token"]
        self.calls.append((key, token))
        if (key, token) != ("acme-vault", "acme-credential"):
            return httpx.Response(403)
        body = json.loads(request.content)
        if "/encrypt/" in request.url.path:
            sealed = base64.b64encode(base64.b64decode(body["plaintext"])[::-1]).decode()
            return httpx.Response(200, json={"data": {"ciphertext": f"svc:{sealed}"}})
        raw = base64.b64decode(body["ciphertext"].removeprefix("svc:"))[::-1]
        return httpx.Response(200, json={"data": {"plaintext": base64.b64encode(raw).decode()}})


def test_an_organisations_own_key_in_the_key_service_seals_its_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = Service()
    original = KmsKeySource.from_settings.__func__  # type: ignore[attr-defined]

    def in_process(cls: Any, settings: Settings, *, env: Mapping[str, str] | None = None) -> Any:
        return original(cls, settings, env=env, transport=httpx.MockTransport(service))

    monkeypatch.setattr(kms_module.KmsKeySource, "from_settings", classmethod(in_process))
    monkeypatch.setenv("ACME_KMS", "acme-credential")
    wanted = {"vault_key_custody": "external_kms", "vault_key_ref": "env:ACME_KMS",
              "vault_key_id": "acme-vault"}  # fmt: skip
    config = _config(tmp_path / "data", vault_key_refs=("env:ACME_KMS",))
    with TestClient(create_app(config), raise_server_exceptions=False) as client:
        admin = _admin(client)
        unset = _org(client, admin, "early", **wanted)
        assert unset.status_code == 400 and _code(unset) == "custody_unavailable"
        monkeypatch.setenv("CODEKAVACH_PRIVACY__VAULT__KMS__ENDPOINT", "https://kms.example.test")
        monkeypatch.setenv("CODEKAVACH_PRIVACY__VAULT__KMS__HOST_ALLOWLIST", '["kms.example.test"]')
        partial = _org(client, admin, "early", vault_key_custody="external_kms")
        assert _code(partial) == "custody_unavailable"

        acme = _in(admin, _org(client, admin, "acme", **wanted))
        scan_id = _finished(client, acme, _start(client, acme, _project(client, acme)))
        assert set(service.calls) == {("acme-vault", "acme-credential")}
        url = f"{API}/scans/{scan_id}/ledger/{_payload_seq(client, acme, scan_id)}"
        assert client.get(url, headers=acme).json()["payload_text"]
        listed = client.get(f"{API}/vault", headers=acme).json()
        assert [vault["key_source"] for vault in listed["vaults"]] == ["kms"]
        assert listed["key_source"] == "key-management service (key acme-vault)"

        # The client withdraws the credential: what is sealed stays sealed.
        monkeypatch.setenv("ACME_KMS", "withdrawn")
        assert _code(client.get(url, headers=acme)) == "vault_key_mismatch"
        # A new scan keeps its engine findings, but no vault opens, so nothing is prepared or sent.
        later = _finished(client, acme, _start(client, acme, _project(client, acme)))
        assert client.get(f"{API}/scans/{later}/ledger", headers=acme).json()["total"] == 0
        assert "privacy-prepare" in client.get(f"{API}/scans/{later}/log", headers=acme).text
        # A review says that the key is the reason, not that the model gave no verdict.
        found = client.get(f"{API}/scans/{later}/findings", headers=acme).json()
        rows = found["items"] if isinstance(found, dict) else found
        chosen = next(row for row in rows if "eval" in json.dumps(row).lower())
        review = client.post(f"{API}/findings/{chosen['id']}/review", headers=acme)
        assert review.status_code == 409 and _code(review) == "review_not_prepared", review.text


def test_changing_the_custody_affects_new_scans_only(client: TestClient) -> None:
    admin = _admin(client)
    acme = _in(admin, _org(client, admin, "acme"))
    project = _project(client, acme)
    before = _finished(client, acme, _start(client, acme, project))
    org = acme["X-CodeKavach-Tenant"]
    body = {"vault_key_custody": "tenant_passphrase"}

    dev = {"username": "local", "password": ADMIN_PASSWORD, "role": "admin"}
    assert client.post(f"{API}/users", json=dev, headers=acme).status_code == 201
    login = client.post(f"{API}/auth/login", json={"username": "local", "password": ADMIN_PASSWORD})
    own = {"Authorization": f"Bearer {login.json()['token']}"}
    assert client.put(f"{API}/orgs/{org}/vault-key", json=body, headers=own).status_code == 403

    changed = client.put(f"{API}/orgs/{org}/vault-key", json=body, headers=admin)
    assert changed.status_code == 200, changed.text
    assert changed.json()["vault_key_custody"] == "tenant_passphrase"
    old = f"{API}/scans/{before}/ledger/{_payload_seq(client, acme, before)}"
    assert client.get(old, headers=acme).status_code == 200
    assert _code(_start(client, acme, project)) == "vault_passphrase_required"
    events = client.get(f"{API}/audit?action=tenant.vault_key", headers=acme).json()["events"]
    assert events[0]["detail"] == {"from": "operator", "to": "tenant_passphrase"}


def test_a_scan_never_falls_back_to_the_servers_passphrase(client: TestClient) -> None:
    """The environment of a scan names the server's passphrase; the custody must win over it."""
    state = _state(client)
    from codekavach.server import vault_access  # noqa: PLC0415

    tenant = Tenant(id="t", name="t", slug="t", vault_key_custody="tenant_passphrase")
    stored = vault_access.described({"privacy": {"level": "L3"}}, tenant, state.config)
    assert vault_access.needs_passphrase(stored)
    from codekavach.config import load_settings  # noqa: PLC0415

    env = scan_env(state.config.home_dir, state.passphrase_env)
    settings = load_settings(target=None, env=env, cli_overrides=stored).settings
    assert vault_access.locked(settings)
    with pytest.raises(SecretResolutionError):
        keys.resolve_secret(str(settings.privacy.vault.passphrase))
