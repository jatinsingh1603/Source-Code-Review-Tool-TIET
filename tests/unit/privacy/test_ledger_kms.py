"""The egress ledger under an external key-management service (E10-03, E12).

The vault could use the service before the ledger could, so any scan that sent or recorded a
payload with ``privacy.vault.key_source = "kms"`` failed when it opened its ledger.
"""

import base64
import json
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from codekavach.config import Settings
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.egress import TokenCounts
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.text import SanitisedText
from codekavach.privacy.egress import ledger as ledger_module
from codekavach.privacy.egress.ledger import (
    HEADER_FILE,
    EgressDraft,
    LedgerKeyError,
    open_reader,
    open_writer,
)
from codekavach.privacy.vault.kms import KmsKeySource
from tests.support.factories import FIXED_NOW, SCAN_ID

TEXT = "def fn_1(param_1):\n    return param_1\n"
SETTINGS = Settings.model_validate(
    {
        "privacy": {
            "vault": {
                "key_source": "kms",
                "kms": {
                    "endpoint": "https://kms.example.test",
                    "key_id": "ledger-key",
                    "token": "env:KMS_TOKEN",
                    "host_allowlist": ["kms.example.test"],
                },
            }
        }
    }
)


class Service:
    """The transit API in process; ``down`` makes it refuse."""

    def __init__(self) -> None:
        self.paths: list[str] = []
        self.down = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        if self.down:
            return httpx.Response(503)
        body = json.loads(request.content)
        if "/encrypt/" in request.url.path:
            sealed = base64.b64encode(base64.b64decode(body["plaintext"])[::-1]).decode()
            return httpx.Response(200, json={"data": {"ciphertext": f"svc:{sealed}"}})
        raw = base64.b64decode(body["ciphertext"].removeprefix("svc:"))[::-1]
        return httpx.Response(200, json={"data": {"plaintext": base64.b64encode(raw).decode()}})


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> Service:
    double = Service()

    def source(settings: Settings, env: Mapping[str, str] | None = None) -> Any:
        return KmsKeySource.from_settings(
            settings, env={"KMS_TOKEN": "synthetic"}, transport=httpx.MockTransport(double)
        )

    monkeypatch.setattr(ledger_module, "load_kms_source", source)
    return double


def _draft() -> EgressDraft:
    return EgressDraft(
        timestamp=FIXED_NOW + timedelta(seconds=1),
        scan_id=SCAN_ID,
        candidate_id=None,
        provider="mock",
        model="mock-1",
        task="triage",
        level=PrivacyLevel.L3,
        payload_hash=sha256_hex(TEXT),
        token_counts=TokenCounts(prompt=9),
        outcome=EgressOutcome.SENT,
    )


def test_a_ledger_is_sealed_and_opened_by_the_service(tmp_path: Path, service: Service) -> None:
    open_writer(tmp_path, key_source="kms", settings=SETTINGS).append(_draft(), SanitisedText(TEXT))
    header = json.loads(next(tmp_path.rglob(HEADER_FILE)).read_bytes())
    assert header["key_source"] == "kms" and header["kdf"] is None
    assert service.paths == ["/v1/transit/encrypt/ledger-key"]
    stored = [path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()]
    assert not any(b"param_1" in data for data in stored)

    found = open_reader(tmp_path, settings=SETTINGS).payload_text(sha256_hex(TEXT))
    assert found is not None and found.expose() == TEXT


def test_a_service_that_refuses_opens_and_creates_nothing(tmp_path: Path, service: Service) -> None:
    open_writer(tmp_path / "a", key_source="kms", settings=SETTINGS).append(
        _draft(), SanitisedText(TEXT)
    )
    service.down = True
    with pytest.raises(LedgerKeyError):
        open_reader(tmp_path / "a", settings=SETTINGS).payload_text(sha256_hex(TEXT))
    with pytest.raises(LedgerKeyError):
        open_writer(tmp_path / "b", key_source="kms", settings=SETTINGS)
    assert not list((tmp_path / "b").rglob(HEADER_FILE))
