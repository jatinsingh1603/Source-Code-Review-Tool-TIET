"""Every hosted kind reaches its own vendor through the guard and the transport (ADR-0012, #241).

The guard and the transport read one rule (``codekavach.config.endpoints``), so a provider without
a ``base_url`` is judged by the host its adapter really contacts. Offline: ``httpx.MockTransport``.
"""

import re
import tomllib
from collections.abc import Callable, Sequence
from functools import partial
from pathlib import Path
from typing import Any

import httpx
import pytest
from hypothesis import example, given
from hypothesis import strategies as st

import codekavach.llm.providers.probe as probe_module
from codekavach.cli.providers import probe_data
from codekavach.config import Settings
from codekavach.config.merge import deep_merge
from codekavach.config.models.llm import ProviderKind, ProviderSettings
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.llm.providers.probe import probe_provider
from codekavach.llm.providers.registry import build_adapter
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.guard import EgressGuard, ScannerRegistry
from codekavach.privacy.egress.models import EgressMeta
from codekavach.privacy.egress.session import EgressSession
from codekavach.privacy.egress.transport import Transport
from tests.support.factories import make_payload
from tests.unit.privacy.test_egress_transport import Clean

ROOT = Path(__file__).resolve().parents[2]
GRANTED = ConsentDecision(granted=True, source="flag")
VENDORS: dict[str, tuple[dict[str, Any], str]] = {
    "anthropic": ({}, "api.anthropic.com"),
    "openai": ({}, "api.openai.com"),
    "gemini": ({}, "generativelanguage.googleapis.com"),
    "xai": ({}, "api.x.ai"),
    "bedrock": ({"region": "eu-west-1"}, "bedrock-runtime.eu-west-1.amazonaws.com"),
    "vertex": (
        {"options": {"project": "proj", "location": "europe-west4"}},
        "europe-west4-aiplatform.googleapis.com",
    ),
}

pytestmark = pytest.mark.privacy


@pytest.fixture(autouse=True)
def keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY",
        "VERTEX_ACCESS_TOKEN", "AWS_SECRET_ACCESS_KEY", "PLAIN_KEY",
    ):  # fmt: skip
        monkeypatch.setenv(name, "synthetic-value")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)


def configured(provider: dict[str, Any], *hosts: str) -> Settings:
    return Settings.model_validate(
        {
            "llm": {"providers": {"p": {"model": "m-1", **provider}}},
            "privacy": {"egress": {"provider_host_allowlist": list(hosts)}},
        }
    )


def dispatch(settings: Settings, provider_id: str = "p") -> tuple[str | None, list[str]]:
    """Send one real adapter request: ``(guard block code, hosts that reached the wire)``."""
    reached: list[str] = []

    def wire(request: httpx.Request) -> httpx.Response:
        reached.append(request.url.host)
        return httpx.Response(200, content=b"{}")

    guard = EgressGuard(ScannerRegistry([Clean()]))
    transport = Transport(
        guard,
        settings,
        http_transport=httpx.MockTransport(wire),
        resolver=lambda _host: ["93.184.216.34"],
    )
    payload: SanitisedPayload = make_payload()
    request = build_adapter(provider_id, settings.llm.providers[provider_id]).prepare(
        TriageTask(), payload
    )
    decision = guard.evaluate(
        request.body,
        EgressMeta(
            provider=provider_id,
            model=request.model,
            level=payload.level,
            payload_hash=payload.payload_hash,
        ),
        settings=settings,
        consent=GRANTED,
        payload_text=payload.text.expose(),
    )
    if decision.ticket is not None:
        transport.send(request, decision.ticket, payload_text=payload.text.expose())
    return decision.block_code, reached


def test_the_table_covers_every_hosted_kind_that_needs_no_base_url() -> None:
    local = {ProviderKind.OLLAMA, ProviderKind.MOCK, ProviderKind.REPLAY, ProviderKind.CLI_BRIDGE}
    needs_url = {
        ProviderKind.AZURE_OPENAI,
        ProviderKind.OPENAI_COMPATIBLE,
        ProviderKind.LITELLM,
        ProviderKind.CUSTOM,
    }
    assert {ProviderKind(kind) for kind in VENDORS} == set(ProviderKind) - local - needs_url


@pytest.mark.parametrize("kind", sorted(VENDORS))
def test_a_vendor_without_base_url_is_sent_when_listed_and_blocked_when_not(kind: str) -> None:
    fields, host = VENDORS[kind]
    provider = {"kind": kind, **fields}
    assert configured(provider).llm.providers["p"].host == host
    assert dispatch(configured(provider, host)) == (None, [host])
    assert dispatch(configured(provider, "other.example.test")) == ("provider_not_allowed", [])
    assert dispatch(configured(provider)) == ("provider_not_allowed", [])


def test_vertex_global_location_has_no_region_prefix() -> None:
    options = {"project": "proj", "location": "global"}
    provider = {"kind": "vertex", "options": options}
    host = "aiplatform.googleapis.com"
    assert dispatch(configured(provider, host)) == (None, [host])


def test_an_unchanged_preset_is_sent_without_listing_its_host() -> None:
    assert dispatch(configured({"preset": "anthropic"})) == (None, ["api.anthropic.com"])
    moved = {"preset": "anthropic", "base_url": "https://elsewhere.example.test"}
    assert dispatch(configured(moved)) == ("provider_not_allowed", [])


@pytest.mark.parametrize(
    "region", ["x.evil.test/", "eu-west-1.evil.test", "a@b", "EU", "-", "a--b"]
)
@pytest.mark.parametrize("kind", ["bedrock", "vertex"])
def test_a_region_cannot_change_the_host(kind: str, region: str) -> None:
    fields: dict[str, Any] = (
        {"region": region}
        if kind == "bedrock"
        else {"options": {"project": "proj", "location": region}}
    )
    with pytest.raises(ValueError, match=r"CK-CFG-0(03|33)"):
        configured({"kind": kind, **fields})


@given(st.text(max_size=40))
@example("eu-west-1\n")
def test_no_accepted_region_leaves_the_vendor_domain(region: str) -> None:
    provider = ProviderSettings(kind=ProviderKind.BEDROCK, model="m", region=region)
    try:
        provider.check("p")
    except ValueError:
        return
    assert provider.host == f"bedrock-runtime.{provider.region}.amazonaws.com"


def _guide_toml() -> dict[str, Any]:
    page = (ROOT / "docs" / "guide" / "providers.md").read_text(encoding="utf-8")
    blocks = [tomllib.loads(text) for text in re.findall(r"```toml\n(.*?)```", page, re.DOTALL)]
    (example,) = [
        block for block in blocks if "internal" in block.get("llm", {}).get("providers", {})
    ]
    return example


def test_the_provider_guide_example_sends(tmp_path: Path) -> None:
    key = tmp_path / "key"
    key.write_text("synthetic", encoding="utf-8")
    patch = {"llm": {"providers": {"internal": {"api_key": f"file:{key}"}}}}
    settings = Settings.model_validate(deep_merge(_guide_toml(), patch))
    assert dispatch(settings, "primary") == (None, ["api.anthropic.com"])
    assert dispatch(settings, "internal") == (None, ["llm.internal.example"])


# --- the probe names the reason -------------------------------------------------------------


@pytest.fixture
def probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., dict[str, Any]]:
    """Run ``probe_provider`` on a fake wire and return what ``providers test`` prints."""

    def run(settings: Settings, *answers: httpx.Response) -> dict[str, Any]:
        replies: Sequence[httpx.Response] = answers or [httpx.Response(200, content=b"{}")]
        wire = httpx.MockTransport(lambda _request: replies[0])
        monkeypatch.setattr(
            probe_module, "EgressSession", partial(EgressSession, http_transport=wire)
        )
        monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path))
        outcome = probe_provider("p", settings, consent=GRANTED)
        provider = settings.llm.providers["p"]
        return probe_data(outcome, provider_id="p", kind=provider.kind.value, settings=settings)

    return run


def test_a_blocked_probe_names_the_host_to_allow(probe: Callable[..., dict[str, Any]]) -> None:
    data = probe(configured({"kind": "anthropic"}))
    assert data["reason_code"] == "host_not_allowed"
    assert 'add "api.anthropic.com" to privacy.egress.provider_host_allowlist' in data["hint"]
    assert 'preset = "anthropic"' in data["hint"]


def test_a_blocked_probe_is_not_reported_as_a_bad_answer(
    probe: Callable[..., dict[str, Any]],
) -> None:
    refused = configured({"kind": "anthropic"}, "api.anthropic.com")
    remote_off = refused.model_copy(
        update={"llm": refused.llm.model_copy(update={"allow_remote": False})}
    )
    assert probe(remote_off)["reason_code"] == "remote_not_allowed"
    answered = {"kind": "openai-compatible", "base_url": "http://127.0.0.1:9/v1"}
    assert probe(configured(answered))["reason_code"] == "bad_response"  # it did answer: "{}"


def test_zero_retention_is_enforced_by_the_guard_too(probe: Callable[..., dict[str, Any]]) -> None:
    """Whoever names the provider: the choice of the scan is not the only check."""

    def required(**fields: Any) -> Settings:
        found = configured({"kind": "anthropic", **fields}, "api.anthropic.com")
        llm = found.llm.model_copy(update={"require_zero_retention": True})
        return found.model_copy(update={"llm": llm})

    assert dispatch(required()) == ("provider_not_allowed", [])
    assert dispatch(required(zero_retention=True)) == (None, ["api.anthropic.com"])
    data = probe(required())
    assert data["reason_code"] == "zero_retention_required"
    assert "zero_retention = true" in data["hint"]
