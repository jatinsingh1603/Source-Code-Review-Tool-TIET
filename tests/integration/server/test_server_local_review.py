"""The model on the client's own network, chosen on the dashboard (E25, ADR-0038).

The model endpoints are a double behind the real egress transport, so what is asserted is the
host of each request that would have left the server.
"""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.privacy.egress.transport import Transport
from codekavach.server.app import create_app
from tests.integration.server.test_server_provider_definitions import (
    HOSTS,
    Endpoint,
    _add,
    _change,
)
from tests.integration.server.test_server_provider_keys import (
    API,
    OPERATOR_KEY,
    Headers,
    _admin,
    _config,
    _project,
)

LAB, VENDOR = "gpu.lab.example", "llm.example.org"
LAB_ADDRESS = "10.0.0.5"  # where the request goes: the address that was checked, not the name
ADDRESSES = {LAB: [LAB_ADDRESS], VENDOR: ["93.184.216.34"]}


@pytest.fixture
def endpoint(monkeypatch: pytest.MonkeyPatch) -> Endpoint:
    double = Endpoint()
    original = Transport.__init__

    def with_double(self: Transport, *args: Any, **kwargs: Any) -> None:
        kwargs["http_transport"] = httpx.MockTransport(double)
        kwargs["resolver"] = lambda host: ADDRESSES[host]
        original(self, *args, **kwargs)

    monkeypatch.setattr(Transport, "__init__", with_double)
    monkeypatch.setenv(HOSTS, f'["{LAB}", "{VENDOR}"]')
    monkeypatch.setenv("CODEKAVACH_PROVIDER_VENDOR_API_KEY", OPERATOR_KEY)
    return double


@pytest.fixture
def client(tmp_path: Path, endpoint: Endpoint) -> Iterator[TestClient]:
    with TestClient(create_app(_config(tmp_path / "data"))) as test_client:
        yield test_client


def _ready(client: TestClient) -> Headers:
    """A server with a model in the lab and a hosted one."""
    admin = _admin(client)
    lab = _add(client, admin, endpoint=f"https://{LAB}/v1", trust_tier="local", key="none")
    assert lab.status_code == 201, lab.text
    assert _add(client, admin, id="vendor").status_code == 201
    return admin


def _choose(client: TestClient, by: Headers, **values: Any) -> Any:
    return client.put(f"{API}/settings", json=values, headers=by)


def _run(client: TestClient, by: Headers, level: str) -> dict[str, Any]:
    body = {"privacy_level": level, "provider": "vendor", "send": True}
    made = client.post(f"{API}/projects/{_project(client, by)}/scans", json=body, headers=by)
    assert made.status_code == 201, made.text
    client.app.state.server.runner.wait(made.json()["id"], timeout=300)  # type: ignore[attr-defined]
    scan: dict[str, Any] = client.get(f"{API}/scans/{made.json()['id']}", headers=by).json()
    assert scan["status"] == "completed", scan
    return scan


def test_an_l0_scan_asks_the_chosen_model_and_nothing_leaves(
    client: TestClient, endpoint: Endpoint
) -> None:
    admin = _ready(client)
    assert client.get(f"{API}/providers/selection", headers=admin).json()["local"] is None
    chosen = _choose(client, admin, local_provider="house")
    assert chosen.status_code == 200, chosen.text
    assert client.get(f"{API}/providers/selection", headers=admin).json()["local"] == {
        "provider": "house",
        "name": "house",
        "model": "house-1",
        "routing": "by_level",
    }
    scan = _run(client, admin, "L0")
    assert {host for host, _key, _model in endpoint.seen} == {LAB_ADDRESS}
    privacy = client.get(f"{API}/scans/{scan['id']}/privacy", headers=admin).json()
    assert privacy["on_site"] >= 1
    assert [(r["provider"], r["stayed"]) for r in privacy["recipients"]] == [("house", True)]
    assert "shown only to the model on the client's own network" in privacy["attestation_text"]


def test_local_first_asks_the_hosted_model_after_an_answer_that_cannot_be_used(
    client: TestClient, endpoint: Endpoint
) -> None:
    """The double's answer names code that is not in this project, so it settles no finding."""
    admin = _ready(client)
    _choose(client, admin, local_provider="house", local_routing="local_first")
    scan = _run(client, admin, "L3")
    hosts = [host for host, _key, _model in endpoint.seen]
    assert set(hosts) == {LAB_ADDRESS, VENDOR}
    assert hosts == sorted(hosts, key=[LAB_ADDRESS, VENDOR].index)  # the lab to its end, first
    privacy = client.get(f"{API}/scans/{scan['id']}/privacy", headers=admin).json()
    assert [(r["provider"], r["stayed"]) for r in privacy["recipients"]] == [
        ("house", True),
        ("vendor", False),
    ]
    assert (privacy["on_site"], privacy["provider"]) == (0, "vendor")


def test_every_judging_model_is_named_and_asked(
    client: TestClient, endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = _ready(client)
    monkeypatch.setenv("CODEKAVACH_LLM__CONSENSUS_MODELS", '["house"]')
    judges = client.get(f"{API}/providers/selection", headers=admin).json()["judges"]
    assert [(each["provider"], each["local"]) for each in judges] == [("house", True)]
    scan = _run(client, admin, "L3")
    assert {host for host, _key, _model in endpoint.seen} == {LAB_ADDRESS, VENDOR}
    privacy = client.get(f"{API}/scans/{scan['id']}/privacy", headers=admin).json()
    assert {r["provider"] for r in privacy["recipients"]} == {"house", "vendor"}
    assert privacy["provider"] == "vendor"


@pytest.mark.parametrize(
    ("values", "code"),
    [
        ({"local_provider": "vendor"}, "local_provider_refused"),  # a hosted one
        ({"local_provider": "nobody"}, "local_provider_refused"),
        ({"local_routing": "local_first"}, "local_provider_missing"),
    ],
)
def test_a_choice_that_could_send_code_out_is_refused(
    client: TestClient, values: dict[str, Any], code: str
) -> None:
    admin = _ready(client)
    refused = _choose(client, admin, **values)
    assert (refused.status_code, refused.json()["error"]["code"]) == (400, code)
    assert client.get(f"{API}/settings", headers=admin).json()["local_provider"] is None


def test_the_chosen_model_cannot_be_moved_out_disabled_or_deleted(client: TestClient) -> None:
    admin = _ready(client)
    _choose(client, admin, local_provider="house")
    gone = client.delete(f"{API}/providers/definitions/house", headers=admin)
    assert (gone.status_code, gone.json()["error"]["code"]) == (409, "provider_in_use")
    lab = {"endpoint": f"https://{LAB}/v1", "key": "none"}
    off = _change(client, admin, **lab, trust_tier="local", enabled=False)
    assert (off.status_code, off.json()["error"]["code"]) == (409, "provider_in_use")
    assert _change(client, admin, **lab, trust_tier="public").status_code == 400
    # Clearing the choice clears what it reviewed as well, and then it can go.
    cleared = _choose(client, admin, local_provider=None).json()
    assert (cleared["local_provider"], cleared["local_routing"]) == (None, "by_level")
    assert client.delete(f"{API}/providers/definitions/house", headers=admin).status_code == 200
