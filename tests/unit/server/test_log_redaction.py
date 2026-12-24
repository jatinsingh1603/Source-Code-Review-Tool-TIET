"""The access log keeps no sign-in code, no state and no bearer token, whatever the provider."""

import logging

import pytest

pytest.importorskip("fastapi")

from codekavach.server.middleware import ACCESS_LOGGER, install_log_redaction, redact_token
from tests.support.perf import processor_seconds

CALLBACKS = (
    "/api/v1/auth/google/callback",
    "/api/v1/auth/oidc/callback",
    "/api/v1/auth/a-later-provider/callback",
)


@pytest.mark.parametrize("path", CALLBACKS)
def test_a_sign_in_callback_keeps_its_path_and_loses_its_query(path: str) -> None:
    line = f'GET {path}?code=one-time-code&state=signed-state HTTP/1.1" 302'
    assert redact_token(line) == f'GET {path}?[redacted] HTTP/1.1" 302'


def test_other_auth_queries_are_left_readable() -> None:
    line = "GET /api/v1/scans?limit=5&access_token=ck_secret"
    assert redact_token(line) == "GET /api/v1/scans?limit=5&access_token=[redacted]"


def test_a_token_under_an_encoded_name_is_redacted_too() -> None:
    line = 'GET /api/v1/scans?a=%20b&access%5Ftoken=ck_secret&%61ccess_token=ck_other HTTP/1.1" 200'
    assert redact_token(line) == (
        'GET /api/v1/scans?a=%20b&access%5Ftoken=[redacted]&%61ccess_token=[redacted] HTTP/1.1" 200'
    )


def test_a_hostile_address_does_not_slow_the_log() -> None:
    started = processor_seconds()
    redact_token("GET /" + "%" * 60_000 + "?" + "%5F&" * 15_000)
    assert processor_seconds() - started < 5


@pytest.mark.parametrize("path", CALLBACKS)
def test_the_access_log_line_itself_is_redacted(
    path: str, caplog: pytest.LogCaptureFixture
) -> None:
    install_log_redaction()
    logger = logging.getLogger(ACCESS_LOGGER)
    with caplog.at_level(logging.INFO, logger=ACCESS_LOGGER):
        # The record uvicorn makes for each request: client, method, path with query, version.
        logger.info(
            '%s - "%s %s HTTP/%s" %d',
            "127.0.0.1:5000", "GET", f"{path}?code=one-time-code&state=signed-state", "1.1", 302,
        )  # fmt: skip
    assert f"{path}?[redacted]" in caplog.text
    assert "one-time-code" not in caplog.text and "signed-state" not in caplog.text
