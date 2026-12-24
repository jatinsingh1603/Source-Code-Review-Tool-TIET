"""Providers added on the dashboard: where they may point, whose key they carry (#273).

The model endpoint is a double behind the real egress transport, so what is asserted is the
request that would have left the server.
"""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.privacy.egress.transport import Transport
from codekavach.server.app import create_app
from tests.integration.server.test_server_provider_keys import (
    ACME_KEY,
    API,
    OPERATOR_KEY,
    VERDICT,
    Headers,
    _admin,
    _config,
    _org,
    _provider,
    _save,
    _scan,
)

HOSTS = "CODEKAVACH_PRIVACY__EGRESS__PROVIDER_HOST_ALLOWLIST"
OWN = {
    "id": "house",
    "wire": "openai-chat",
    "endpoint": "https://llm.example.org/v1",
    "model": "house-1",
}


class Endpoint:
    """An OpenAI-compatible service: the host, key and model of each request it was sent."""

    def __init__(self) -> None:
        self.seen: list[tuple[str, str, str]] = []
        self.status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        key = request.headers.get("authorization", "").removeprefix("Bearer ")
        key = key or request.headers.get("x-api-key", "")
        self.seen.append((request.url.host, key, str(json.loads(request.content).get("model"))))
        usage = {"prompt_tokens": 1000, "completion_tokens": 500}
        message = {"role": "assistant", "content": VERDICT}
        answer = {"choices": [{"message": message}], "usage": usage}
        return httpx.Response(self.status, json=answer)


@pytest.fixture
def endpoint(monkeypatch: pytest.MonkeyPatch) -> Endpoint:
    double = Endpoint()
    original = Transport.__init__

    def with_double(self: Transport, *args: Any, **kwargs: Any) -> None:
        kwargs["http_transport"] = httpx.MockTransport(double)
        kwargs["resolver"] = lambda _host: ["93.184.216.34"]
        original(self, *args, **kwargs)

    monkeypatch.setattr(Transport, "__init__", with_double)
    monkeypatch.setenv(HOSTS, '["llm.example.org", "other.example.org", "gpu.lab.example"]')
    for name in ("ANTHROPIC_API_KEY", "CODEKAVACH_PROVIDER_HOUSE_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    return double


@pytest.fixture
def client(tmp_path: Path, endpoint: Endpoint) -> Iterator[TestClient]:
    with TestClient(create_app(_config(tmp_path / "data"))) as test_client:
        yield test_client


def _add(client: TestClient, by: Headers, **changes: Any) -> Any:
    body = {name: value for name, value in {**OWN, **changes}.items() if value is not None}
    return client.post(f"{API}/providers/definitions", json=body, headers=by)


def _change(client: TestClient, by: Headers, **changes: Any) -> Any:
    body = {name: value for name, value in {**OWN, **changes}.items() if name != "id"}
    return client.put(f"{API}/providers/definitions/house", json=body, headers=by)


def _test(client: TestClient, by: Headers, provider: str = "house") -> dict[str, Any]:
    answer = client.post(f"{API}/providers/{provider}/test", json={}, headers=by)
    assert answer.status_code == 200, answer.text
    return dict(answer.json())


def test_a_provider_is_added_tested_used_by_a_scan_and_deleted(
    client: TestClient, endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = _admin(client)
    prices = {"price_input_per_mtok": 2.0, "price_output_per_mtok": 8.0}
    added = _add(client, admin, **prices)
    assert added.status_code == 201, added.text
    assert added.json()["key_variable"] == "CODEKAVACH_PROVIDER_HOUSE_API_KEY"
    row = _provider(client, admin, "house")
    assert (row["configured"], row["endpoint"]) == (False, OWN["endpoint"])  # no key yet
    assert row["prices"] == {"input_per_mtok": 2.0, "output_per_mtok": 8.0}

    monkeypatch.setenv("CODEKAVACH_PROVIDER_HOUSE_API_KEY", OPERATOR_KEY)
    assert _provider(client, admin, "house")["configured"]
    assert _test(client, admin)["ok"]
    assert endpoint.seen == [("llm.example.org", OPERATOR_KEY, "house-1")]

    scan = _scan(client, admin, "house")
    assert (scan["status"], scan["model"]) == ("completed", "house-1")
    assert {host for host, _key, _model in endpoint.seen} == {"llm.example.org"}
    usage = client.get(f"{API}/providers/usage", headers=admin).json()["usage"]
    (own,) = [item for item in usage if item["provider"] == "house"]
    expected = (own["input_tokens"] * 2 + own["output_tokens"] * 8) / 1_000_000
    assert own["cost_usd"] == pytest.approx(expected, abs=1e-4)
    assert own["cost_usd"] > 0

    gone = client.delete(f"{API}/providers/definitions/house", headers=admin)
    assert gone.status_code == 200
    names = [item["id"] for item in client.get(f"{API}/providers", headers=admin).json()]
    assert "house" not in names
    assert client.delete(f"{API}/providers/definitions/house", headers=admin).status_code == 404


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"endpoint": "https://evil.example.net/v1"}, "endpoint_not_allowed"),
        ({"endpoint": "http://llm.example.org/v1"}, "endpoint_not_allowed"),
        ({"endpoint": "http://127.0.0.1:9000/v1", "trust_tier": "local"}, "endpoint_not_allowed"),
        ({"endpoint": "http://localhost:9000", "trust_tier": "local"}, "endpoint_not_allowed"),
        ({"endpoint": "http://0x7f.1:9000/v1", "trust_tier": "local"}, "endpoint_not_allowed"),
        ({"endpoint": "https://[::1]/v1", "trust_tier": "local"}, "endpoint_not_allowed"),
        ({"endpoint": "http://169.254.169.254/latest", "trust_tier": "private",
          "allow_insecure_http": True}, "endpoint_not_allowed"),
        ({"endpoint": "http://10.0.0.7:8000/v1", "trust_tier": "private",
          "allow_insecure_http": True}, "endpoint_not_allowed"),
        ({"endpoint": "https://llm.example.org@evil.example.net/v1"}, "endpoint_not_allowed"),
        ({"endpoint": "https://llm.example.org/v1?next=x"}, "endpoint_not_allowed"),
        ({"endpoint": "https://llm.example.org/v1#x"}, "endpoint_not_allowed"),
        ({"endpoint": "https://user:word@llm.example.org/v1"}, "endpoint_not_allowed"),
        ({"preset": "groq"}, "invalid_provider"),
        ({"preset": "groq", "wire": None}, "invalid_provider"),
        ({"preset": "ollama", "wire": None, "endpoint": None}, "invalid_provider"),
        ({"preset": "agentrouter_codex", "wire": None, "endpoint": None}, "invalid_provider"),
        ({"key": "env:PATH"}, "key_ref_not_allowed"),
        ({"key": "env:CODEKAVACH_SERVER_KEY"}, "key_ref_not_allowed"),
        ({"key": "file:/etc/passwd"}, "key_ref_not_allowed"),
        ({"key": "sk-a-key-and-no-reference"}, "key_not_reference"),
        ({"wire": "anthropic-messages", "key": "none"}, "key_required"),
        ({"price_input_per_mtok": 1.0}, "invalid_provider"),
        ({"id": "openai"}, "provider_exists"),
        ({"id": "agentrouter"}, "provider_exists"),
        ({"id": "a__b"}, "invalid_provider_id"),
        ({"id": "definitions"}, "provider_exists"),
        ({"terms": {"operator": "House", "retention_days": 3}}, "invalid_provider"),
    ],
)  # fmt: skip
def test_what_a_web_form_may_not_ask_for_is_refused_and_nothing_is_sent(
    client: TestClient, endpoint: Endpoint, changes: dict[str, Any], code: str
) -> None:
    admin = _admin(client)
    refused = _add(client, admin, **changes)
    assert refused.status_code in {400, 409}, refused.text
    assert refused.json()["error"]["code"] == code
    assert client.get(f"{API}/providers/definitions", headers=admin).json() == []
    assert endpoint.seen == []


def test_the_vendors_variable_is_never_sent_to_another_host(
    client: TestClient, endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A gateway that speaks a vendor's protocol is not the vendor."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", OPERATOR_KEY)
    admin = _admin(client)
    assert _add(client, admin, wire="anthropic-messages").status_code == 201
    assert not _provider(client, admin, "house")["configured"]
    assert not _test(client, admin)["ok"]
    assert endpoint.seen == []


def test_a_new_address_never_receives_the_keys_saved_for_the_old_one(
    client: TestClient, endpoint: Endpoint
) -> None:
    admin = _admin(client)
    assert _add(client, admin).status_code == 201
    acme = _org(client, admin, "acme")
    assert _save(client, acme, "house", ACME_KEY).status_code == 200
    assert _test(client, acme)["ok"]
    assert endpoint.seen == [("llm.example.org", ACME_KEY, "house-1")]

    same = _change(client, admin, model="house-2")
    assert (same.status_code, same.json()["keys_deleted"]) == (200, 0)
    assert _test(client, acme)["ok"]
    moved = _change(client, admin, endpoint="https://other.example.org/v1")
    assert (moved.status_code, moved.json()["keys_deleted"]) == (200, 1)
    assert not _test(client, acme)["ok"]
    assert {host for host, _key, _model in endpoint.seen} == {"llm.example.org"}


def test_a_server_of_your_own_needs_its_host_on_the_list_and_no_key(
    client: TestClient, endpoint: Endpoint
) -> None:
    admin = _admin(client)
    own = {"endpoint": "http://gpu.lab.example:8000/v1", "key": "none"}
    assert _add(client, admin, **own).status_code == 400  # plain http, and nobody said why
    added = _add(client, admin, **own, trust_tier="private", allow_insecure_http=True)
    assert added.status_code == 201, added.text
    row = _provider(client, admin, "house")
    assert (row["configured"], row["trust_tier"], row["key_refs"]) == (True, "private", [])
    # The transport has the last word: the name resolves to a public address here.
    result = _test(client, admin)
    assert (result["ok"], result["message"]) == (False, "public_address_not_allowed")
    assert endpoint.seen == []


def test_the_terms_that_were_read_are_what_the_page_says(client: TestClient) -> None:
    admin = _admin(client)
    terms = {"operator": "House AI", "retention_days": 7, "training": "no",
             "docs_url": "https://house.example.org/terms", "checked": "2026-12-01"}  # fmt: skip
    assert _add(client, admin, terms=terms).status_code == 201
    row = _provider(client, admin, "house")
    assert "House AI keeps requests and answers for up to 7 days" in row["retention_note"]
    assert (row["terms"]["verified"], row["terms"]["retention_days"]) == (True, 7)


def test_only_an_operator_changes_the_providers_of_the_server(
    client: TestClient, endpoint: Endpoint
) -> None:
    admin = _admin(client)
    acme = _org(client, admin, "acme")
    account = {"username": "ada", "password": "synthetic-Passw0rd-1", "role": "admin"}
    made = client.post(f"{API}/users", json=account, headers=acme)
    assert made.status_code == 201, made.text
    login = {"username": "ada", "password": "synthetic-Passw0rd-1"}
    token = client.post(f"{API}/auth/login", json=login).json()["token"]
    ada = {"Authorization": f"Bearer {token}", "X-CodeKavach-Tenant": acme["X-CodeKavach-Tenant"]}
    assert _add(client, ada).status_code == 403
    assert client.get(f"{API}/providers/definitions", headers=ada).status_code == 403
    assert _add(client, admin).status_code == 201
    assert _provider(client, ada, "house")["endpoint"] == OWN["endpoint"]  # everyone may use it


def test_the_default_provider_is_neither_deleted_nor_switched_off(
    client: TestClient, endpoint: Endpoint
) -> None:
    admin = _admin(client)
    assert _add(client, admin).status_code == 201
    chosen = client.put(f"{API}/settings", json={"default_provider": "house"}, headers=admin)
    assert chosen.status_code == 200, chosen.text
    gone = client.delete(f"{API}/providers/definitions/house", headers=admin)
    assert (gone.status_code, gone.json()["error"]["code"]) == (409, "provider_in_use")
    assert _change(client, admin, enabled=False).status_code == 409


def test_checks_are_kept_for_the_organisation_and_lead_to_their_ledger_entries(
    client: TestClient, endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEKAVACH_PROVIDER_HOUSE_API_KEY", OPERATOR_KEY)
    admin = _admin(client)
    assert _add(client, admin).status_code == 201
    health = _test(client, admin)
    run = client.post(f"{API}/providers/house/conformance", json={}, headers=admin)
    assert run.status_code == 200, run.text
    states = {check["id"]: check["status"] for check in run.json()["checks"]}
    assert (states["consent"], states["answers"], states["schema"], states["fail_closed"]) == (
        "passed", "passed", "passed", "passed")  # fmt: skip

    checks = {item["kind"]: item for item in client.get(
        f"{API}/providers/checks", headers=admin).json()}  # fmt: skip
    assert checks["health"]["id"] == health["check_id"]
    assert (checks["conformance"]["id"], checks["conformance"]["model"]) == (
        run.json()["id"], "house-1")  # fmt: skip

    url = f"{API}/providers/checks/{health['check_id']}/ledger"
    entries = client.get(url, headers=admin).json()
    assert [entry["outcome"] for entry in entries] == ["sent", "completed"]
    assert entries[0]["seq"] == health["ledger_seq"]
    assert "def handler(request)" in entries[0]["payload"]
    assert OPERATOR_KEY not in json.dumps(entries)

    acme = _org(client, admin, "acme")
    assert client.get(f"{API}/providers/checks", headers=acme).json() == []
    assert client.get(url, headers=acme).status_code == 404


def test_the_selection_is_the_one_a_scan_makes(
    client: TestClient, endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = _admin(client)
    assert _add(client, admin).status_code == 201
    assert _add(client, admin, id="second", key="none", model="second-1").status_code == 201
    found = client.get(f"{API}/providers/selection", headers=admin).json()["auto"]
    tried = {item["provider"]: (item["state"], item["reason"]) for item in found["tried"]}
    assert tried == {"house": ("skipped", "no_key_available"), "second": ("chosen", None)}
    scan = _scan(client, admin, "auto")
    assert (scan["provider"], found["provider"]) == ("second", "second")

    monkeypatch.setenv("CODEKAVACH_PROVIDER_HOUSE_API_KEY", OPERATOR_KEY)
    again = client.get(f"{API}/providers/selection", headers=admin).json()
    assert again["auto"]["provider"] == "house"


def test_a_definition_gives_way_to_the_same_id_in_the_configuration(
    client: TestClient, endpoint: Endpoint, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Merged, the key of the one could go to the host of the other."""
    admin = _admin(client)
    assert _add(client, admin).status_code == 201
    entry = {"kind": "openai-compatible", "base_url": "https://other.example.org/v1",
             "model": "file-1", "api_key": "env:FILE_KEY"}  # fmt: skip
    monkeypatch.setenv("FILE_KEY", "synthetic-file-key-00001")
    for name, value in entry.items():
        monkeypatch.setenv(f"CODEKAVACH_LLM__PROVIDERS__HOUSE__{name.upper()}", value)
    monkeypatch.setenv("CODEKAVACH_PROVIDER_HOUSE_API_KEY", OPERATOR_KEY)
    assert _test(client, admin)["ok"]
    assert endpoint.seen == [("other.example.org", "synthetic-file-key-00001", "file-1")]
    (shown,) = client.get(f"{API}/providers/definitions", headers=admin).json()
    assert shown["in_use"] is False
