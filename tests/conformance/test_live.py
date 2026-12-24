"""Live conformance: the probe against a real provider (E22-04).

Skipped, never failed, unless ``CODEKAVACH_CONFORMANCE_LIVE=1`` is set and the provider's key
reference resolves. Never run in CI. The provider ids are taken from
``CODEKAVACH_CONFORMANCE_PROVIDERS`` (comma separated, default ``agentrouter``), the settings from
your own configuration.

Refused, as a failure, for a provider whose retention and training terms nobody has read: not even
the synthetic payload goes to it (``docs/process/provider-conformance.md``). One provider gets at
most ``LIVE_LIMITS.max_requests`` requests.
"""

import json
import os
from collections.abc import Mapping
from functools import partial
from pathlib import Path
from typing import Any

import httpx
import pytest

from codekavach.config import Settings, load_settings
from codekavach.config.models.llm import BudgetSettings, key_available
from codekavach.config.provider_terms import describe_provider
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.llm.providers import probe as probe_module
from codekavach.llm.providers.probe import probe_provider
from codekavach.llm.selection import ProviderNotConfigured, settings_for_provider
from codekavach.privacy.egress.session import EgressSession
from tests.conformance.support import LIVE_VARIABLE

pytestmark = pytest.mark.conformance

PROVIDERS = [
    name.strip()
    for name in os.environ.get("CODEKAVACH_CONFORMANCE_PROVIDERS", "agentrouter").split(",")
    if name.strip()
]
# A probe is one request; an adapter may change a refused one twice. The rest is a safety margin
# against a loop, and the tokens cover the output limit that is reserved for each request.
LIVE_LIMITS = BudgetSettings(
    max_requests=4, max_total_input_tokens=40_000, max_total_output_tokens=80_000
)
GRANTED = ConsentDecision(granted=True, source="flag")


def why_not_live(provider_id: str, settings: Settings, env: Mapping[str, str]) -> str | None:
    """Why ``provider_id`` is skipped, or ``None`` when the probe may be sent.

    Raises:
        AssertionError: its terms were never read.
    """
    if env.get(LIVE_VARIABLE) != "1" or env.get("CI"):
        return f"live conformance runs only with {LIVE_VARIABLE}=1 and never in CI"
    provider = settings.llm.providers[provider_id]
    if not key_available(provider):
        return f"the key reference of {provider_id} does not resolve"
    _, facts = describe_provider(provider_id, provider, settings)
    # None: nothing leaves for a third party, so there are no terms to read
    assert facts["verified"] is not False, (
        f"the retention and training terms of {provider_id} were never read: record them in the "
        "file named by llm.provider_terms_file (docs/process/provider-conformance.md)"
    )
    return None


@pytest.mark.enable_socket
@pytest.mark.parametrize("provider_id", PROVIDERS)
def test_the_provider_answers_the_probe_with_a_valid_verdict(
    provider_id: str, tmp_path: Path
) -> None:
    if os.environ.get(LIVE_VARIABLE) != "1" or os.environ.get("CI"):
        pytest.skip(f"live conformance runs only with {LIVE_VARIABLE}=1 and never in CI")
    try:
        settings = settings_for_provider(load_settings(target=None).settings, provider_id)
    except ProviderNotConfigured:
        pytest.skip(f"provider {provider_id} is not configured")
    if reason := why_not_live(provider_id, settings, os.environ):
        pytest.skip(reason)
    outcome = probe_provider(
        provider_id,
        settings,
        structured=True,
        timeout=90.0,
        consent=GRANTED,
        state_dir=tmp_path,
        limits=LIVE_LIMITS,
    )
    assert outcome.ok, outcome.reason_code
    assert outcome.structured_output == "passed"


# --- the gate and the cap themselves, offline ---------------------------------------------------


def _hosted(**llm: Any) -> Settings:
    entry = {"kind": "openai", "model": "m", "api_key": "env:SYNTHETIC_KEY"}
    return Settings.model_validate(
        {
            "llm": {"providers": {"p": {**entry, **llm.pop("entry", {})}}, **llm},
            "privacy": {
                "egress": {"provider_host_allowlist": ["*.example.test", "api.openai.com"]}
            },
        }
    )


def test_a_provider_whose_terms_were_never_read_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live = {LIVE_VARIABLE: "1"}
    monkeypatch.setenv("SYNTHETIC_KEY", "synthetic")
    unread = {"base_url": "https://gateway.example.test/v1"}
    with pytest.raises(AssertionError, match="were never read"):
        why_not_live("p", _hosted(entry=unread), live)
    assert why_not_live("p", _hosted(), live) is None
    assert why_not_live("p", _hosted(entry=unread), {**live, "CI": "1"}) is not None
    # what the operator read and wrote down counts
    record = tmp_path / "terms.yaml"
    record.write_text(
        "schema_version: 1\nproviders:\n  p:\n    operator: Example\n    hosting: vendor\n"
        '    retention_days: 0\n    training: "no"\n    checked: 2026-12-24\n',
        encoding="utf-8",
    )
    told = _hosted(entry=unread, provider_terms_file=str(record))
    assert why_not_live("p", told, live) is None
    monkeypatch.delenv("SYNTHETIC_KEY")
    assert "does not resolve" in str(why_not_live("p", _hosted(), live))


def test_a_probe_stops_at_the_request_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SYNTHETIC_KEY", "synthetic")
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    body = {"error": {"message": "Unsupported parameter: 'response_format'"}}
    near = {"kind": "openai-compatible", "base_url": "http://127.0.0.1:8000/v1"}
    seen: list[int] = []

    def refuse(_request: httpx.Request) -> httpx.Response:
        seen.append(1)
        return httpx.Response(400, content=json.dumps(body).encode())

    wire = httpx.MockTransport(refuse)
    monkeypatch.setattr(probe_module, "EgressSession", partial(EgressSession, http_transport=wire))
    runs = []
    for limits in (None, BudgetSettings(max_requests=1)):
        seen.clear()
        outcome = probe_provider("p", _hosted(entry=near), consent=GRANTED, limits=limits)
        assert not outcome.ok
        runs.append(len(seen))
    assert runs[0] > runs[1] == 1
    assert LIVE_LIMITS.max_requests is not None and LIVE_LIMITS.max_requests <= 20
