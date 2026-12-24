"""An adapter plugin in a distribution of its own, as another company would ship one (ADR-0036)."""

from pathlib import Path

import pytest

from tests.support.pipeline import write_fake_distribution

GROUP = "codekavach.providers"
MODULE = '''
"""A wire format of its own: ``{"engine", "question", "material"}`` answered with ``content``."""

import json

from codekavach.config.models.llm import ProviderKind
from codekavach.llm.providers.base import PreparedRequest, ProviderCapabilities, parse_response
from codekavach.llm.providers.registry import AdapterSpec
from codekavach.llm.tasks.base import CandidateFacts

CAPABILITIES = ProviderCapabilities(structured_output=False, context_window=100_000)


class Acme:
    capabilities = CAPABILITIES

    def __init__(self, provider_id, settings, key, request):
        self.id = provider_id
        self.settings = settings
        self.key = key

    def prepare(self, task, payload):
        rubric, material = task.render_parts(payload, CandidateFacts.from_payload(payload))
        body = json.dumps(
            {"engine": self.settings.model, "question": rubric, "material": material}
        )
        headers = {"content-type": "application/json"}
        if self.key is not None:
            headers["x-acme-key"] = self.key.get_secret_value()
        return PreparedRequest(
            provider="somebody-else",
            model="another-model",
            method="POST",
            url=self.settings.endpoint.rstrip("/") + "/ask",
            headers=headers,
            body=body.encode("utf-8"),
            payload_hash="0" * 64,
            task="another-task",
            prompt_version="v0",
            prompt_hash="0" * 64,
            static_text=(rubric, material),
        )

    def respond(self, request):
        raise AssertionError("an adapter plugin is never an offline provider")

    def parse(self, raw):
        return parse_response(raw)


spec = AdapterSpec(ProviderKind.CUSTOM, CAPABILITIES, Acme)
wrong_kind = AdapterSpec(ProviderKind.OPENAI, CAPABILITIES, Acme)
'''


def install(
    monkeypatch: pytest.MonkeyPatch,
    site: Path,
    *,
    dist: str = "acme-codekavach",
    name: str = "acme",
    target: str = "ck_acme_adapter:spec",
) -> None:
    """Put the distribution ``dist`` with one adapter called ``name`` on the import path."""
    write_fake_distribution(
        site,
        dist,
        "1.0",
        entry_points={GROUP: {name: target}},
        modules={"ck_acme_adapter.py": MODULE},
    )
    monkeypatch.syspath_prepend(str(site))
