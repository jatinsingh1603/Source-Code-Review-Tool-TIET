"""A retried request passes the guard again and is ledgered again (I1, I4; E12, E22).

The retry loop is ``codekavach.llm.lifecycle``; the transport sends once. These tests join the
two over a fake wire, so a retry that skipped the guard or the ledger would show here.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from codekavach.config import Settings
from codekavach.config.models.llm import BudgetSettings
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.llm.budget import Prices, ScanBudget
from codekavach.llm.lifecycle import ManagedSession
from codekavach.llm.providers.registry import REGISTRY
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.guard import EgressGuard, ScannerRegistry
from codekavach.privacy.egress.models import EgressMeta, LeakHit
from codekavach.privacy.egress.session import Dispatch, EgressSession
from codekavach.privacy.egress.transport import Transport
from tests.support.factories import make_payload

PROVIDER = {"kind": "openai-compatible", "model": "m", "base_url": "https://llm.example.org/v1"}
SETTINGS = Settings.model_validate(
    {
        "llm": {"allow_remote": True, "default_provider": "p", "providers": {"p": PROVIDER}},
        "privacy": {"level": "L3", "egress": {"provider_host_allowlist": ["llm.example.org"]}},
    }
)
KEY = SecretStr("sk-test-SYNTHETICKEY0000")  # pragma: allowlist secret
PAYLOAD = make_payload()


class Watcher:
    """A scanner that counts what it reads and refuses the attempt numbered ``refuse``."""

    id = "watcher"

    def __init__(self, refuse: int | None = None) -> None:
        self.reads = 0
        self.refuse = refuse

    def scan(self, body: bytes, meta: EgressMeta) -> Sequence[LeakHit]:
        self.reads += 1
        if self.reads != self.refuse:
            return ()
        return (LeakHit(scanner_id=self.id, block_code="residual_secret", count=1, first_offset=0),)


class Ledger:
    def __init__(self) -> None:
        self.outcomes: list[EgressOutcome] = []

    def append(self, draft: Any, payload: Any = None) -> Any:
        self.outcomes.append(draft.outcome)
        return type("Sealed", (), {"seq": len(self.outcomes)})()


class Rig:
    """The managed session of a scan over a wire that answers from a script."""

    def __init__(self, *answers: httpx.Response | Exception, refuse: int | None = None) -> None:
        self.answers = list(answers)
        self.sent = 0
        self.slept: list[float] = []
        self.watcher, self.ledger = Watcher(refuse), Ledger()
        guard = EgressGuard(ScannerRegistry([self.watcher]))
        session = EgressSession(
            settings=SETTINGS,
            state_dir=Path(),
            vault=None,  # type: ignore[arg-type]  # the scanner under test never reads it
            scan_id="s",
            consent=ConsentDecision(granted=True, source="flag"),
        )
        session._guard = guard
        session._ledger = self.ledger  # type: ignore[assignment]
        session._transport = Transport(
            guard,
            SETTINGS,
            http_transport=httpx.MockTransport(self.wire),
            resolver=lambda _host: ["93.184.216.34"],
        )
        self.managed = ManagedSession(
            session,
            provider_settings=SETTINGS.llm.providers["p"],
            budget=ScanBudget(BudgetSettings(), Prices()),
            cache=None,
            max_retries=2,
            sleep=self.slept.append,
        )

    def wire(self, _request: httpx.Request) -> httpx.Response:
        self.sent += 1
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def ask(self) -> Dispatch:
        adapter = REGISTRY["openai-compatible"].build("p", SETTINGS.llm.providers["p"], KEY)
        request = adapter.prepare(TriageTask(), PAYLOAD)
        return self.managed.dispatch(
            request, provider="p", model="m", task="triage", payload=PAYLOAD
        )


SENT, COMPLETED = EgressOutcome.SENT, EgressOutcome.COMPLETED
OK = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]}).encode()


@pytest.mark.parametrize("status", [429, 503, 529])
def test_every_retry_is_read_by_the_guard_and_ledgered(status: int) -> None:
    rig = Rig(httpx.Response(status), httpx.Response(status), httpx.Response(200, content=OK))
    assert rig.ask().status == 200
    assert (rig.sent, rig.watcher.reads) == (3, 3)
    assert rig.ledger.outcomes == [SENT, COMPLETED] * 3
    assert len(rig.slept) == 2
    assert 0.5 <= rig.slept[0] <= 1.5
    assert 1.0 <= rig.slept[1] <= 3.0


def test_a_connection_error_is_retried_and_the_last_one_is_reported() -> None:
    rig = Rig(httpx.ConnectError("refused"))
    assert rig.ask().error_kind == "connect"
    assert (rig.sent, rig.watcher.reads) == (3, 3)
    assert rig.ledger.outcomes == [SENT, EgressOutcome.FAILED] * 3


def test_a_retry_the_guard_refuses_is_not_sent() -> None:
    rig = Rig(httpx.Response(503), refuse=2)
    result = rig.ask()
    assert (result.kind, result.block_code) == ("blocked", "residual_secret")
    assert rig.sent == 1
    assert rig.ledger.outcomes == [SENT, COMPLETED, EgressOutcome.BLOCKED]
