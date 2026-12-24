"""The database URL: which drivers, and what ``sslmode`` means to the one that ships."""

import ssl
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from sqlalchemy import make_url

from codekavach.server.db.engine import _tls, server_engine

ADDRESS = "postgresql+pg8000://ck@db.example.org/ck"


@pytest.mark.parametrize(
    ("query", "context"),
    [("", "none"), ("?sslmode=disable", False), ("?sslmode=prefer", None),
     ("?sslmode=require", True)],
)  # fmt: skip
def test_sslmode_becomes_what_the_driver_takes(query: str, context: Any) -> None:
    url, arguments = _tls(make_url(ADDRESS + query))
    assert url.render_as_string() == ADDRESS  # the driver would refuse a parameter it lacks
    assert arguments == ({} if context == "none" else {"ssl_context": context})


def test_verify_full_checks_the_certificate_and_the_name() -> None:
    context = _tls(make_url(ADDRESS + "?sslmode=verify-full"))[1]["ssl_context"]
    assert context.verify_mode is ssl.CERT_REQUIRED and context.check_hostname


@pytest.mark.parametrize("query", ["?sslmode=verify", "?sslmode=require&sslrootcert=/ca.pem",
                                   "?sslrootcert=/ca.pem"])  # fmt: skip
def test_what_it_cannot_honour_is_refused(query: str) -> None:
    with pytest.raises(ValueError, match="sslmode"):
        server_engine(ADDRESS + query)


def test_a_missing_authority_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="sslrootcert"):
        server_engine(f"{ADDRESS}?sslmode=verify-full&sslrootcert={tmp_path}/none.pem")


def test_an_unknown_database_is_refused_without_naming_the_password() -> None:
    with pytest.raises(ValueError, match="must start with") as error:
        server_engine("mysql://ck:secret-word@db/ck")  # pragma: allowlist secret
    assert "secret-word" not in str(error.value)
