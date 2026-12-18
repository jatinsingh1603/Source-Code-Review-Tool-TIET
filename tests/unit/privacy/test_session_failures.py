"""A request that fails after it was ledgered as sent gets one failed follow-up and no text."""

import json
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.core.models.enums import EgressOutcome
from codekavach.privacy.egress.guard import EgressGuard, ScannerRegistry
from codekavach.privacy.egress.models import EgressBlocked
from codekavach.privacy.egress.scanners import BudgetScanner
from codekavach.privacy.egress.session import Dispatch, EgressSession
from codekavach.privacy.egress.transport import TransportError
from tests.support.factories import make_payload

PAYLOAD = make_payload()


class Request:
    model = "m"
    body = json.dumps({"payload": PAYLOAD.text.expose()}).encode()


class Ledger:
    def __init__(self) -> None:
        self.outcomes: list[EgressOutcome] = []
        self.block_codes: list[str | None] = []

    def append(self, draft: Any, payload: Any = None) -> Any:
        self.outcomes.append(draft.outcome)
        self.block_codes.append(draft.block_code)
        return type("Sealed", (), {"seq": len(self.outcomes)})()


def session(*, dry_run: bool = False) -> tuple[EgressSession, Ledger]:
    settings = Settings()
    budget = BudgetScanner()
    budget.bind(None, settings)
    made = EgressSession(
        settings=settings,
        state_dir=Path(),
        vault=None,  # type: ignore[arg-type]  # no scanner reads it
        scan_id="s",
        consent=None,
        dry_run=dry_run,
    )
    ledger = Ledger()
    made._guard = EgressGuard(ScannerRegistry((budget,)))
    made._ledger = ledger  # type: ignore[assignment]
    made._transport = object()  # type: ignore[assignment]
    return made, ledger


def send(made: EgressSession, respond: Any) -> Dispatch:
    return made.dispatch(
        Request(),  # type: ignore[arg-type]
        provider="mock",
        model="m",
        task="triage",
        payload=PAYLOAD,
        respond=respond,
    )


def _raises(error: BaseException) -> Any:
    def respond() -> Any:
        raise error

    return respond


@pytest.mark.parametrize(
    ("error", "kind", "block"),
    [
        (EgressBlocked("residual_secret"), "refused", "residual_secret"),
        (TransportError("timeout"), "timeout", None),
        (ValueError("provider said: secret text"), "provider_error", None),
    ],
)
def test_a_failure_after_sending_is_followed_up_once(
    error: BaseException, kind: str, block: str | None
) -> None:
    made, ledger = session()
    result = send(made, _raises(error))
    assert (result.kind, result.error_kind, result.block_code) == ("failed", kind, block)
    assert ledger.outcomes == [EgressOutcome.SENT, EgressOutcome.FAILED]
    assert "secret text" not in repr(result)
    assert result.ledger_seq == 1


def test_a_live_send_without_an_open_transport_fails_closed() -> None:
    made, ledger = session()
    result = send(made, None)
    assert (result.kind, result.error_kind) == ("failed", "provider_error")
    assert ledger.outcomes == [EgressOutcome.SENT, EgressOutcome.FAILED]


def test_a_dry_run_records_the_request_without_sending_it() -> None:
    made, ledger = session(dry_run=True)
    result = send(made, lambda: pytest.fail("a dry run must not call the provider"))
    assert result.kind == "dry_run"
    assert ledger.outcomes == [EgressOutcome.NOT_SENT_DRY_RUN]


def test_a_dry_run_that_the_guard_refuses_is_ledgered_as_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    made, ledger = session(dry_run=True)
    guard = made._guard
    assert guard is not None

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise EgressBlocked("ticket_expired")

    monkeypatch.setattr(guard, "redeem", refuse)
    result = send(made, lambda: None)
    assert (result.kind, result.block_code) == ("blocked", "ticket_expired")
    assert ledger.outcomes == [EgressOutcome.BLOCKED]


def test_a_session_that_is_not_open_refuses_to_dispatch() -> None:
    made, _ = session()
    made._ledger = None
    with pytest.raises(RuntimeError, match="not open"):
        send(made, lambda: None)


def test_the_dispatch_text_names_no_body() -> None:
    result = Dispatch("answered", status=200, body=b"original text")
    assert "original text" not in str(result)
    assert str(result) == "Dispatch(answered, block=None, status=200)"
