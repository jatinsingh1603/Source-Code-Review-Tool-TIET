"""``codekavach serve init-admin``: the first administrator, from stdin only, once per tenant."""

from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from codekavach.server.auth.passwords import verify_password
from codekavach.server.db.engine import Database
from codekavach.server.db.models import Membership, Tenant, User
from tests.support.cli import run_cli


def _run(data: Path, *args: str, stdin: str = "") -> tuple[int, str]:
    result = run_cli(["serve", "init-admin", "--data-dir", str(data), *args], input=stdin)
    return result.exit_code, result.stdout + result.stderr


def test_creates_the_admin_and_refuses_a_second_time(tmp_path: Path) -> None:
    code, out = _run(tmp_path, "--email", "Ops@Example.org", "--password-stdin",
                     stdin="a-long-secret-1\n")  # fmt: skip
    assert code == 0, out
    assert "a-long-secret-1" not in out
    db = Database(tmp_path / "server.db")
    with db.transaction() as session:
        user = session.query(User).filter(User.username == "ops@example.org").one()
        assert user.role == "admin" and verify_password("a-long-secret-1", user.password_hash)
        assert session.get(Membership, ("tenant_default", user.id)) is not None
    db.dispose()
    code, out = _run(tmp_path, "--email", "ops@example.org", "--password-stdin",
                     stdin="another-secret-2\n")  # fmt: skip
    assert code != 0 and "already has an administrator" in out
    code, out = _run(tmp_path, "--email", "ops@example.org", "--password-stdin", "--force",
                     stdin="another-secret-2\n")  # fmt: skip
    assert code == 0, out
    db = Database(tmp_path / "server.db")
    with db.transaction() as session:
        user = session.query(User).filter(User.username == "ops@example.org").one()
        assert verify_password("another-secret-2", user.password_hash)
    db.dispose()


def test_a_named_tenant_is_created(tmp_path: Path) -> None:
    code, out = _run(tmp_path, "--email", "lead@acme.test", "--tenant", "acme",
                     "--password-stdin", stdin="acme-secret-123\n")  # fmt: skip
    assert code == 0, out
    db = Database(tmp_path / "server.db")
    with db.transaction() as session:
        assert session.query(Tenant).filter(Tenant.slug == "acme").count() == 1
    db.dispose()


def test_the_password_comes_only_from_stdin_and_must_be_long(tmp_path: Path) -> None:
    code, out = _run(tmp_path, "--email", "ops@example.org")
    assert code != 0 and "standard input" in out
    code, out = _run(tmp_path, "--email", "ops@example.org", "--password-stdin", stdin="short\n")
    assert code != 0 and "at least 10" in out
