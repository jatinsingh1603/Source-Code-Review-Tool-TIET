"""The first administrator: no built-in password, a forced change, and the recovery command."""

import hashlib
import sqlite3
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from sqlalchemy import literal, select
from sqlalchemy.exc import IntegrityError

from codekavach.server import audit
from codekavach.server.app import create_app
from codekavach.server.auth.passwords import (
    DUMMY_HASH,
    FORMER_DEFAULT_PASSWORD,
    hash_password,
    needs_rehash,
    verify_password,
)
from codekavach.server.auth.tokens import issue_token
from codekavach.server.config import (
    ADMIN_PASSWORD_ENV,
    ADMIN_PASSWORD_FILE_ENV,
    FORCE_PASSWORD_CHANGE_ENV,
    INITIAL_PASSWORD_FILE,
    AdminPasswordError,
    ServerConfig,
)
from codekavach.server.db.engine import Database
from codekavach.server.db.models import AuditEvent, User
from codekavach.server.db.tenancy import DEFAULT_TENANT, add_member
from codekavach.server.routers import auth
from codekavach.server.state import ServerState
from tests.support.cli import run_cli
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"
NEW_PASSWORD = "chosen-by-the-admin-42"  # pragma: allowlist secret


@pytest.fixture(autouse=True)
def _no_ambient_password(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (ADMIN_PASSWORD_ENV, ADMIN_PASSWORD_FILE_ENV, FORCE_PASSWORD_CHANGE_ENV):
        monkeypatch.delenv(name, raising=False)


@contextmanager
def _serve(data: Path, **changes: Any) -> Iterator[tuple[TestClient, Any]]:
    config = ServerConfig(data_dir=data, ui_dir=None, workers=1, seed=False, **changes)
    app = create_app(config)
    with TestClient(app) as client:
        yield client, app.state.server


def _login(client: TestClient, password: str, username: str = "admin") -> Any:
    response = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    client.cookies.clear()  # each call authenticates with the header it names
    return response


def _bearer(response: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {response.json()['token']}"}


def _change(client: TestClient, headers: dict[str, str], old: str, new: str) -> Any:
    body = {"current_password": old, "new_password": new}
    return client.post(f"{API}/me/password", json=body, headers=headers)


def test_no_password_is_built_in(tmp_path: Path) -> None:
    with _serve(tmp_path) as (client, _):
        for guess in (FORMER_DEFAULT_PASSWORD, "admin", "password", "changeme"):
            assert _login(client, guess).status_code == 401


def test_generated_password_is_handed_out_once_and_kept_in_a_private_file(tmp_path: Path) -> None:
    with _serve(tmp_path) as (client, state):
        path = state.config.initial_password_path
        assert path.name == INITIAL_PASSWORD_FILE
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 or sys.platform == "win32"
        password = state.take_generated_admin_password()
        assert password is not None and len(password) >= 20
        assert state.take_generated_admin_password() is None
        assert path.read_text(encoding="utf-8").strip() == password
        # Only the hash is stored: the value is nowhere in the database files.
        for file in tmp_path.glob("server.db*"):
            assert password.encode() not in file.read_bytes()
        signed_in = _login(client, password)
        assert signed_in.status_code == 200
        # Somebody who closes the page here must still be able to read the password.
        assert path.read_text(encoding="utf-8").strip() == password
        assert _change(client, _bearer(signed_in), password, "short").status_code == 422
        assert path.exists()
        assert _change(client, _bearer(signed_in), password, NEW_PASSWORD).status_code == 200
        assert not path.exists(), "the file goes when admin has another password"


def test_the_password_file_goes_with_the_password_it_holds(tmp_path: Path) -> None:
    """At the first sign-in where nobody has to choose one, and when an administrator sets one."""
    with _serve(tmp_path / "kept", force_password_change=False) as (client, state):
        assert _login(client, state.take_generated_admin_password()).status_code == 200
        assert not state.config.initial_password_path.exists()
    with _serve(tmp_path / "set") as (client, state):
        path = state.config.initial_password_path
        with state.db.transaction() as session:
            other = User(id="usr_2", username="second", full_name="", role="viewer",
                         password_hash="", must_change_password=False)  # fmt: skip
            session.add(other)
            session.add(User(id="usr_3", username="third", full_name="", role="viewer",
                             password_hash="", must_change_password=False))  # fmt: skip
            session.flush()
            add_member(session, DEFAULT_TENANT, other.id, "admin")
            add_member(session, DEFAULT_TENANT, "usr_3", "viewer")
            headers = {"Authorization": f"Bearer {issue_token(session, other, 600)}"}
            admin = session.scalars(select(User).where(User.username == "admin")).one().id
        body = {"password": NEW_PASSWORD}
        assert client.patch(f"{API}/users/usr_3", json=body, headers=headers).status_code == 200
        assert path.exists(), "another account's password is not the one in the file"
        assert client.patch(f"{API}/users/{admin}", json=body, headers=headers).status_code == 200
        assert not path.exists()


def test_first_sign_in_must_choose_a_new_password(tmp_path: Path) -> None:
    with _serve(tmp_path) as (client, state):
        password = state.take_generated_admin_password()
        response = _login(client, password)
        assert response.json()["must_change_password"] is True
        assert response.json()["user"]["must_change_password"] is True
        headers = _bearer(response)
        blocked = client.get(f"{API}/projects", headers=headers)
        assert blocked.status_code == 403
        assert blocked.json()["error"]["code"] == "password_change_required"
        assert client.post(f"{API}/users", json={}, headers=headers).status_code == 403
        assert (
            client.post(f"{API}/me/tokens", json={"name": "x"}, headers=headers).status_code == 403
        )
        me = client.get(f"{API}/auth/me", headers=headers)
        assert me.status_code == 200 and me.json()["must_change_password"] is True
        assert _change(client, headers, password, password).status_code == 400
        assert _change(client, headers, password, "short").status_code == 422
        public = _change(client, headers, password, FORMER_DEFAULT_PASSWORD)
        assert public.json()["error"]["code"] == "unusable_password"
        assert _change(client, headers, password, NEW_PASSWORD).status_code == 200
        assert client.get(f"{API}/projects", headers=headers).status_code == 200
        assert client.get(f"{API}/auth/me", headers=headers).json()["must_change_password"] is False
        assert _login(client, password).status_code == 401
        assert _login(client, NEW_PASSWORD).json()["must_change_password"] is False


def test_a_cookie_session_meets_the_same_gate(tmp_path: Path) -> None:
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD) as (client, _):
        client.post(f"{API}/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
        blocked = client.get(f"{API}/projects")
        assert blocked.json()["error"]["code"] == "password_change_required"
        csrf = {"X-CSRF-Token": client.cookies["ck_csrf"]}
        assert _change(client, csrf, ADMIN_PASSWORD, NEW_PASSWORD).status_code == 200
        assert client.get(f"{API}/projects").status_code == 200


def test_a_single_sign_on_session_has_no_password_to_replace(tmp_path: Path) -> None:
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD) as (client, state):
        with state.db.transaction() as session:
            admin = session.scalars(select(User)).one()
            assert admin.must_change_password is True
            token = issue_token(session, admin, 600, single_sign_on=True)
        headers = {"Authorization": f"Bearer {token}"}
        assert client.get(f"{API}/projects", headers=headers).status_code == 200
        assert client.get(f"{API}/auth/me", headers=headers).json()["must_change_password"] is False


def test_a_supplied_password_is_temporary_too_and_leaves_no_file(tmp_path: Path) -> None:
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD) as (client, state):
        assert state.take_generated_admin_password() is None
        assert not state.config.initial_password_path.exists()
        response = _login(client, ADMIN_PASSWORD)
        assert response.json()["must_change_password"] is True
        assert client.get(f"{API}/scans", headers=_bearer(response)).status_code == 403


def test_password_file_and_opt_out_come_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = tmp_path / "admin-secret"
    secret.write_text(ADMIN_PASSWORD + "\n", encoding="utf-8")
    monkeypatch.setenv(ADMIN_PASSWORD_FILE_ENV, str(secret))
    monkeypatch.setenv(FORCE_PASSWORD_CHANGE_ENV, "0")
    with _serve(tmp_path / "data") as (client, _):
        response = _login(client, ADMIN_PASSWORD)
        assert response.json()["must_change_password"] is False
        assert client.get(f"{API}/projects", headers=_bearer(response)).status_code == 200
    secret.unlink()  # needed for the first start only
    with _serve(tmp_path / "data") as (client, _):
        assert _login(client, ADMIN_PASSWORD).status_code == 200


def test_unusable_supplied_passwords_stop_the_first_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ADMIN_PASSWORD_FILE_ENV, str(tmp_path / "missing"))
    with pytest.raises(AdminPasswordError, match="cannot be read"), _serve(tmp_path / "a"):
        pass
    for unusable, words in (("short", "at least 10"), (FORMER_DEFAULT_PASSWORD, "published")):
        with (
            pytest.raises(AdminPasswordError, match=words) as refused,
            _serve(tmp_path / "b", admin_password=unusable),
        ):
            pass
        assert unusable not in str(refused.value)


def test_a_supplied_password_opens_the_account_whatever_surrounds_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sign-in request drops spaces at either end, so a stored space would lock everybody out."""
    monkeypatch.setenv(ADMIN_PASSWORD_ENV, f"{ADMIN_PASSWORD} \r")
    with _serve(tmp_path / "variable") as (client, _):
        assert _login(client, ADMIN_PASSWORD).status_code == 200
        reset = ["admin", "reset-password", "--password-stdin", "--data-dir",
                 str(tmp_path / "variable")]  # fmt: skip
        assert run_cli(reset, input=f" {NEW_PASSWORD}  \n").exit_code == 0
        assert _login(client, NEW_PASSWORD).status_code == 200
    made = ["serve", "init-admin", "--email", "asha@example.org", "--password-stdin",
            "--data-dir", str(tmp_path / "command")]  # fmt: skip
    assert run_cli(made, input=f"{ADMIN_PASSWORD} \n").exit_code == 0
    with _serve(tmp_path / "command") as (client, _):
        assert _login(client, ADMIN_PASSWORD, "asha@example.org").status_code == 200
    monkeypatch.delenv(ADMIN_PASSWORD_ENV)
    secret = tmp_path / "secret"
    secret.write_bytes(b"\xef\xbb\xbf" + ADMIN_PASSWORD.encode() + b"\r\n")  # a Windows editor's
    monkeypatch.setenv(ADMIN_PASSWORD_FILE_ENV, str(secret))
    with _serve(tmp_path / "file") as (client, _):
        assert _login(client, ADMIN_PASSWORD).status_code == 200


def test_a_password_nobody_could_enter_is_refused(tmp_path: Path) -> None:
    for unusable, words in (("x" * 257, "more than 256"), ("\udcff" * 12, "UTF-8")):
        with (
            pytest.raises(AdminPasswordError, match=words),
            _serve(tmp_path / "a", admin_password=unusable),
        ):
            pass


def test_a_second_server_starting_at_once_leaves_the_first_ones_password_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = ServerState(ServerConfig(data_dir=tmp_path, seed=False))
    second = ServerState(ServerConfig(data_dir=tmp_path, seed=False))
    first.bootstrap()
    password = first.config.initial_password_path.read_text(encoding="utf-8")
    try:
        # The second one looked before the first one's account was there.
        monkeypatch.setattr("codekavach.server.state.func.count", lambda *_: literal(0))
        with pytest.raises(IntegrityError):
            second.bootstrap()
    finally:
        monkeypatch.undo()
        first.close()
        second.close()
    assert first.config.initial_password_path.read_text(encoding="utf-8") == password


@pytest.mark.parametrize("configured", [None, FORMER_DEFAULT_PASSWORD, ADMIN_PASSWORD])
def test_an_older_installation_loses_the_published_password(
    tmp_path: Path, configured: str | None
) -> None:
    """The upgrade replaces it before the server answers, and ends the sessions it opened."""
    with (
        _serve(tmp_path, admin_password=ADMIN_PASSWORD) as (_, state),
        state.db.transaction() as session,
    ):
        admin = session.scalars(select(User)).one()
        admin.password_hash = hash_password(FORMER_DEFAULT_PASSWORD)
        admin.must_change_password = None
        stolen = issue_token(session, admin, 600)
    with _serve(tmp_path, admin_password=configured) as (client, state):
        assert state.admin_account == "replaced"
        generated = state.take_generated_admin_password()
        assert (generated is None) == (configured == ADMIN_PASSWORD)
        assert _login(client, FORMER_DEFAULT_PASSWORD).status_code == 401
        old = {"Authorization": f"Bearer {stolen}"}
        assert client.get(f"{API}/auth/me", headers=old).status_code == 401
        assert _login(client, generated or ADMIN_PASSWORD).json()["must_change_password"] is True
    with _serve(tmp_path, admin_password=configured) as (client, state):
        assert state.admin_account is None, "once"


def test_the_upgrade_does_not_need_the_password_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with (
        _serve(tmp_path, admin_password=ADMIN_PASSWORD) as (_, state),
        state.db.transaction() as session,
    ):
        session.scalars(select(User)).one().password_hash = hash_password(FORMER_DEFAULT_PASSWORD)
    monkeypatch.setenv(ADMIN_PASSWORD_FILE_ENV, str(tmp_path / "gone"))
    with _serve(tmp_path) as (client, state):
        generated = state.take_generated_admin_password()
        assert generated is not None and _login(client, generated).status_code == 200


def test_a_password_an_admin_sets_for_someone_is_temporary(tmp_path: Path) -> None:
    given, reset_to = "set-by-the-admin", "reset-by-the-admin"
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD) as (client, _):
        admin = _bearer(_login(client, ADMIN_PASSWORD))
        assert _change(client, admin, ADMIN_PASSWORD, NEW_PASSWORD).status_code == 200
        user = {"username": "meera", "password": given, "role": "developer"}
        public = {**user, "password": FORMER_DEFAULT_PASSWORD}
        assert client.post(f"{API}/users", json=public, headers=admin).status_code == 400
        short = {"password": "nine-char"}  # pragma: allowlist secret
        assert client.post(f"{API}/users", json=user | short, headers=admin).status_code == 422
        created = client.post(f"{API}/users", json=user, headers=admin)
        assert created.status_code == 201, created.text
        assert created.json()["must_change_password"] is True
        path = f"{API}/users/{created.json()['id']}"
        assert client.patch(path, json=short, headers=admin).status_code == 422
        meera = _login(client, given, "meera")
        assert client.get(f"{API}/findings", headers=_bearer(meera)).status_code == 403
        assert _change(client, _bearer(meera), given, "meera-own-password").status_code == 200
        assert client.get(f"{API}/projects", headers=_bearer(meera)).status_code == 200
        # An administrator's reset makes it temporary again; a service account can be exempted.
        reset = client.patch(path, json={"password": reset_to}, headers=admin)
        assert reset.json()["must_change_password"] is True
        exempt = client.patch(path, json={"must_change_password": False}, headers=admin)
        assert exempt.json()["must_change_password"] is False
        service = {"password": given, "must_change_password": False}
        assert (
            client.patch(path, json=service, headers=admin).json()["must_change_password"] is False
        )


def test_init_admin_sets_a_temporary_password(tmp_path: Path) -> None:
    arguments = ["serve", "init-admin", "--email", "asha@example.org", "--password-stdin",
                 "--data-dir", str(tmp_path)]  # fmt: skip
    refused = run_cli(arguments, input=FORMER_DEFAULT_PASSWORD + "\n")
    assert refused.exit_code != 0 and "published" in refused.stderr
    made = run_cli(arguments, input=ADMIN_PASSWORD + "\n")
    assert made.exit_code == 0, made.stderr
    with _serve(tmp_path) as (client, state):
        assert state.admin_account is None, "no second administrator is made"
        signed_in = _login(client, ADMIN_PASSWORD, "asha@example.org")
        assert signed_in.json()["must_change_password"] is True


def test_reset_password_command_recovers_the_admin(tmp_path: Path) -> None:
    command = ["admin", "reset-password", "--data-dir", str(tmp_path)]
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD) as (client, state):
        old = _bearer(_login(client, ADMIN_PASSWORD))
        result = run_cli(command)
        assert result.exit_code == 0, result.stderr
        temporary = result.stdout.strip()
        assert len(temporary) >= 20 and "\n" not in temporary
        assert temporary not in result.stderr
        assert client.get(f"{API}/auth/me", headers=old).status_code == 401, "sessions revoked"
        assert _login(client, ADMIN_PASSWORD).status_code == 401
        assert _login(client, temporary).json()["must_change_password"] is True
        chosen = run_cli([*command, "--password-stdin"], input=NEW_PASSWORD + "\n")
        assert chosen.exit_code == 0, chosen.stderr
        assert NEW_PASSWORD not in chosen.stdout + chosen.stderr
        assert _login(client, NEW_PASSWORD).status_code == 200
        audit.flush(state.db)
        with state.db.transaction() as session:
            rows = session.scalars(select(AuditEvent).where(AuditEvent.actor == "cli:admin"))
            assert [row.action for row in rows] == ["user.password_reset"] * 2
            assert audit.verify_audit_chain(session)[0]


def test_reset_password_command_refuses_what_it_cannot_do(tmp_path: Path) -> None:
    missing = run_cli(["admin", "reset-password", "--data-dir", str(tmp_path / "none")])
    assert missing.exit_code != 0
    assert "no server database" in missing.stderr
    command = ["admin", "reset-password", "--data-dir", str(tmp_path)]
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD):
        unknown = run_cli([*command, "--username", "ghost"])
        assert unknown.exit_code != 0
        assert "no account named ghost" in unknown.stderr
        short = run_cli([*command, "--password-stdin"], input="short\n")
        assert short.exit_code != 0
        assert "at least 10" in short.stderr


def test_reset_password_command_names_a_wrong_setting(tmp_path: Path) -> None:
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD):
        pass
    refused = run_cli(["admin", "reset-password", "--data-dir", str(tmp_path)],
                      env={"CODEKAVACH_SERVER_JOB_MODE": "batch"})  # fmt: skip
    assert refused.exit_code == 2
    assert "CODEKAVACH_SERVER_JOB_MODE" in refused.stderr


def test_an_older_database_gains_the_new_columns(tmp_path: Path) -> None:
    db = Database(tmp_path / "server.db")
    with db.transaction() as session:
        session.add(User(id="usr_old", username="old", role="viewer", password_hash="x"))
    db.dispose()
    with sqlite3.connect(tmp_path / "server.db") as connection:
        connection.execute("ALTER TABLE users DROP COLUMN must_change_password")
        connection.execute("ALTER TABLE session_tokens DROP COLUMN single_sign_on")
    connection.close()
    again = Database(tmp_path / "server.db")
    with again.transaction() as session:
        assert not session.scalars(select(User)).one().must_change_password
    again.dispose()


def test_sign_in_takes_the_email_address_in_any_case(tmp_path: Path) -> None:
    def add(username: str, email: str) -> None:
        body = {"username": username, "password": f"{username}-password", "email": email}
        assert client.post(f"{API}/users", json=body, headers=admin).status_code == 201

    with _serve(tmp_path, admin_password=ADMIN_PASSWORD, login_attempts_per_minute=100) as (
        client,
        _,
    ):
        admin = _bearer(_login(client, ADMIN_PASSWORD))
        _change(client, admin, ADMIN_PASSWORD, NEW_PASSWORD)
        add("eve", "Eve@x.org")
        add("zoya", "\u00c9lodie@x.org")
        assert _login(client, "zoya-password", "\u00c9lodie@x.org").status_code == 200
        for typed in ("eve", "EVE", "Eve@x.org", "eve@X.ORG"):
            signed_in = _login(client, "eve-password", typed)
            assert signed_in.status_code == 200, typed
            assert signed_in.json()["user"]["username"] == "eve"
        unknown = _login(client, "eve-password", "nobody@x.org")
        wrong = _login(client, "not-the-password", "eve@x.org")
        assert unknown.status_code == wrong.status_code == 401
        assert unknown.json()["error"] == wrong.json()["error"]
        # A user name wins over somebody else's address.
        add("team@x.org", "")
        add("omar", "team@x.org")
        assert _login(client, "omar-password", "team@x.org").status_code == 401
        assert _login(client, "team@x.org-password", "team@x.org").status_code == 200
        # Two accounts with one address: it names neither, and both user names still work.
        add("mallory", "eve@x.org")
        for password in ("eve-password", "mallory-password"):
            assert _login(client, password, "eve@x.org").status_code == 401
        assert _login(client, "eve-password", "eve").status_code == 200


def test_the_development_dashboard_may_send_every_header_it_uses(tmp_path: Path) -> None:
    """The dashboard's API client sends these; a browser asks first when it runs on another port."""
    used = "authorization,x-csrf-token,x-codekavach-tenant,x-codekavach-vault-passphrase"
    ask = {
        "Origin": "http://localhost:5173",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": used,
    }
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD, dev=True) as (client, _):
        assert client.options(f"{API}/projects", headers=ask).status_code == 200
        ask["Access-Control-Request-Headers"] = "x-something-else"
        assert client.options(f"{API}/projects", headers=ask).status_code == 400


def test_a_password_stored_by_an_older_release_is_stored_again_at_the_next_sign_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    salt = b"0123456789abcdef"
    digest = hashlib.scrypt(NEW_PASSWORD.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    older = f"scrypt$16384$8$1${salt.hex()}${digest.hex()}"
    with _serve(tmp_path, admin_password=ADMIN_PASSWORD) as (client, state):
        with state.db.transaction() as session:
            session.scalars(select(User)).one().password_hash = older
        checked: list[str] = []

        def counting(password: str, stored: str) -> bool:
            checked.append(stored)
            return verify_password(password, stored)

        monkeypatch.setattr(auth, "verify_password", counting)
        assert _login(client, "not the password").status_code == 401
        assert checked == [older, DUMMY_HASH], "a cheap old hash would answer sooner"
        assert _login(client, NEW_PASSWORD).status_code == 200
        with state.db.transaction() as session:
            stored = session.scalars(select(User)).one().password_hash
        assert not needs_rehash(stored)
        assert _login(client, NEW_PASSWORD).status_code == 200
