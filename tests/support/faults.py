"""Fault injection over the privacy steps of the prepare stage and the egress guard (E28-01).

``inject_failure`` breaks one named step for the rest of a test, in one of two ways:

- ``raise``: the step raises a plain ``RuntimeError``, not the typed error it is written to
  raise, so the test proves the stage fails closed on any exception and not only on the ones it
  expects.
- ``passthrough``: the step returns a wrong result without raising. Only the redactor has this
  mode: it returns its input with nothing redacted, and a later control (the egress guard) has to
  notice.

``PrivacyStep`` lists the steps in the order the stage runs them; a step the enumeration does not
know fails loudly instead of being skipped.
"""

from collections.abc import Callable, Sequence
from enum import StrEnum
from typing import Any, Literal

import pytest

from codekavach.privacy import sanitise
from codekavach.privacy.egress.guard import EgressGuard
from codekavach.privacy.pseudonymise import engine
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.redact.redactor import Redactor
from codekavach.privacy.slicing.select import StrategySelector
from codekavach.privacy.vault.store import Vault

Mode = Literal["raise", "passthrough"]


class PrivacyStep(StrEnum):
    """The privacy steps a candidate goes through, in order."""

    SLICING = "slicing"
    DETECTION = "detection"
    REDACTION = "redaction"
    PSEUDONYMISATION = "pseudonymisation"
    VALIDATION = "validation"
    VAULT_WRITE = "vault_write"
    GUARD = "guard"


def _raising(*args: object, **kwargs: object) -> Any:
    raise RuntimeError("injected fault")


_TARGETS: dict[PrivacyStep, tuple[object, str]] = {
    PrivacyStep.SLICING: (StrategySelector, "build"),
    PrivacyStep.DETECTION: (sanitise, "detect_all"),
    PrivacyStep.REDACTION: (Redactor, "redact"),
    PrivacyStep.PSEUDONYMISATION: (Pseudonymiser, "process"),
    PrivacyStep.VALIDATION: (engine, "check_against"),
    PrivacyStep.VAULT_WRITE: (Vault, "put"),
    PrivacyStep.GUARD: (EgressGuard, "evaluate"),
}


def _unredacted(original: Callable[..., Any]) -> Callable[..., Any]:
    def redact(self: Redactor, text: str, spans: Sequence[object], **kwargs: Any) -> Any:
        return original(self, text, (), **kwargs)

    return redact


def inject_failure(monkeypatch: pytest.MonkeyPatch, step: PrivacyStep, mode: Mode) -> None:
    """Break ``step`` in ``mode`` until the test ends (``monkeypatch`` restores it).

    Raises:
        ValueError: ``step`` is not a ``PrivacyStep``, or ``passthrough`` is asked of a step
            other than redaction.
    """
    if step not in _TARGETS:
        raise ValueError(f"unknown privacy step: {step!r}")
    owner, name = _TARGETS[PrivacyStep(step)]
    if mode == "raise":
        monkeypatch.setattr(owner, name, _raising)
        return
    if step is not PrivacyStep.REDACTION:
        raise ValueError("only the redactor has a passthrough mode")
    monkeypatch.setattr(owner, name, _unredacted(getattr(owner, name)))
