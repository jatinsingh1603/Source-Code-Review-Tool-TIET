"""A project reviewed by two scripted models: one on the client's network, one hosted (E25).

Every stage is the shipped one and the ledger is real; only the answers are scripted. ``HOUSE`` is
``llm.local_provider`` and ``HOSTED`` the default provider, a remote one that needs consent.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.core.models import Candidate
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.llm.providers.base import ProviderError, RawResponse
from tests.support.context_scan import (
    PASSPHRASE_VARIABLE,
    STAGES,
    Answer,
    ContextScan,
    ScriptedProvider,
    verdict,
    write_project,
)
from tests.support.ingest import SALT_HEX, stages_registry

HOUSE = "house"
HOSTED = "vendor"
THIRD = "other"
QUERY = """\
def {name}(cursor, {arg}):
    cursor.execute("SELECT a FROM b WHERE c = " + {arg})
    return cursor.fetchone()
"""
FILES = {
    "vault_core/ledger.py": QUERY.format(name="settle_position", arg="position_ref"),
    "shop/orders.py": QUERY.format(name="find_order", arg="order_ref"),
    "sealed/keys.py": QUERY.format(name="load_material", arg="material_ref"),
}


class Model(ScriptedProvider):
    """A scripted model under the id of its settings entry, which can be switched off."""

    def __init__(self, provider_id: str, *script: Callable[[str], Answer]) -> None:
        super().__init__(script=script or (lambda _prompt: verdict(True, confidence="high"),))
        self.id = provider_id
        self.down = False
        self.unusable = False  # its adapter cannot be built

    def respond(self, request: Any) -> RawResponse:
        if self.down:
            self.prompts.append("")
            raise ConnectionError("the model server is down")
        return super().respond(request)


@dataclass
class TwoModels:
    """The two models, and scans of one project with both."""

    root: Path
    monkeypatch: pytest.MonkeyPatch
    house: Model = field(default_factory=lambda: Model(HOUSE))
    hosted: Model = field(default_factory=lambda: Model(HOSTED))
    third: Model = field(default_factory=lambda: Model(THIRD))  # asked only when it is named

    @classmethod
    def of(
        cls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str] | None = None
    ) -> "TwoModels":
        return cls(write_project(tmp_path, files or FILES), monkeypatch)

    def settings(
        self, llm: dict[str, Any] | None = None, privacy: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """The overrides of a scan: ``vault_core`` at L0, ``sealed`` never sent, the rest at L3."""
        return {
            "llm": {
                "tasks": ["triage"],
                "verify": "off",
                "default_provider": HOSTED,
                "local_provider": HOUSE,
                "providers": {
                    HOUSE: {"kind": "mock"},
                    HOSTED: {
                        "kind": "anthropic",
                        "preset": "anthropic",
                        "model": "scripted-1",
                        "api_key": "env:CK_TEST_VENDOR_KEY",
                    },
                    THIRD: {
                        "kind": "anthropic",
                        "preset": "anthropic",
                        "model": "scripted-1",
                        "api_key": "env:CK_TEST_VENDOR_KEY",
                    },
                },
                **(llm or {}),
            },
            "privacy": {
                "never_send": ["sealed/**"],
                "paths": [{"pattern": "vault_core/**", "level": "L0"}],
                **(privacy or {}),
            },
        }

    def scan(
        self,
        llm: dict[str, Any] | None = None,
        privacy: dict[str, Any] | None = None,
        *,
        consent: bool = True,
        no_send: bool = False,
        stages: tuple[str, ...] = STAGES,
    ) -> ContextScan:
        models = {HOUSE: self.house, HOSTED: self.hosted, THIRD: self.third}
        self.monkeypatch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")

        def build(provider_id: str, *_a: object, **_k: object) -> Model:
            if models[provider_id].unusable:
                raise ProviderError("no_adapter")
            return models[provider_id]

        self.monkeypatch.setattr("codekavach.llm.stages.build_provider", build)
        loaded = load_settings(
            target=self.root,
            env={
                "CODEKAVACH_HOME": str(self.root.parent / "home"),
                "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
                "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
            },
            cli_overrides=self.settings(llm, privacy),
        )
        outcome = run_scan(
            loaded,
            str(self.root),
            salt=ScanSalt.from_hex(SALT_HEX),
            registry=stages_registry(*stages),
            persist=False,
            consent=ConsentDecision(granted=True, source="flag") if consent else None,
            no_send=no_send,
        )
        return ContextScan(outcome, loaded.settings)


def by_path(found: ContextScan) -> dict[str, str]:
    """The candidate id of the finding in each file."""
    candidates = found.store.get_list(keys.CANDIDATES, Candidate)
    return {c.locations[0].path: str(c.id) for c in candidates}


def asked(found: ContextScan) -> dict[str, list[str]]:
    """The providers each file's finding was sent to, each once and in ledger order, by file."""
    names = {candidate: path for path, candidate in by_path(found).items()}
    sent: dict[str, list[str]] = {}
    for record in found.ledger():
        if record.outcome.value == "sent":
            sent.setdefault(names[str(record.candidate_id)], []).append(record.provider)
    return {path: list(dict.fromkeys(providers)) for path, providers in sent.items()}


def answer(vulnerable: bool | None, reasoning: str = "The value reaches the query.") -> Answer:
    """A verdict; one that decides nothing asks for the body of a function that is not there."""
    ask = [("callee_body", "fn_missing")] if vulnerable is None else []
    return verdict(vulnerable, confidence="high", reasoning=reasoning, ask=ask)
