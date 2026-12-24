"""The JSON error body for failures the dashboard can explain."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from codekavach.config.errors import ConfigError, ConfigErrorCode
from codekavach.privacy.egress.ledger import LedgerKeyError
from codekavach.server.errors import install_handlers


def _client(error: Exception) -> TestClient:
    app = FastAPI()
    install_handlers(app)

    @app.get("/boom")
    def boom() -> None:
        raise error

    return TestClient(app, raise_server_exceptions=False)


def test_a_vault_key_mismatch_is_a_409_with_a_hint() -> None:
    response = _client(LedgerKeyError("the key does not open this ledger")).get("/boom")
    assert response.status_code == 409
    error = response.json()["error"]
    assert error["code"] == "vault_key_mismatch"
    assert "passphrase" in error["hint"]


def test_other_errors_stay_internal() -> None:
    response = _client(RuntimeError("secret detail")).get("/boom")
    assert response.status_code == 500
    assert "secret detail" not in response.text


def test_a_missing_back_end_answers_501_backend_unavailable() -> None:
    from codekavach.cli.errors import BackendUnavailableError  # noqa: PLC0415

    app = FastAPI()
    install_handlers(app)

    @app.get("/missing")
    def missing() -> None:
        raise BackendUnavailableError("the SBOM back end is not part of this build", hint="E99")

    response = TestClient(app).get("/missing")
    assert response.status_code == 501
    assert response.json()["error"]["code"] == "backend_unavailable"


def test_a_configuration_that_cannot_be_used_is_named_without_its_place() -> None:
    error = ConfigError.single(
        ConfigErrorCode.CK_CFG_005, "a data file is missing", source="/srv/client/x", hint="copy it"
    )
    response = _client(error).get("/boom")
    assert response.status_code == 500
    said = response.json()["error"]
    assert (said["code"], said["message"], said["hint"]) == (
        "configuration_invalid", "a data file is missing", "copy it",
    )  # fmt: skip
    assert "/srv/client" not in response.text
