"""What the egress ledger of a scan says to the gate: blocked payloads, levels and the chain.

Owning epic: E03 with E11 (ADR-0047). ``[gate]`` can ask that a scan fails when the guard blocked a
payload, when a payload was sent at a lower privacy level than required, or when the ledger is
missing or was altered. The answer is read from the ledger itself and not from the scan's own
summary, and a ledger that cannot be read fails every check that needs it.

A model on the client's own machine or network (``llm.local_provider``, or a provider with the trust
tier ``local``) may see code that nobody else may, so ``gate.require_level`` leaves it out.
"""

from dataclasses import dataclass
from pathlib import Path

from codekavach.config.models.root import Settings
from codekavach.core.models import PrivacyLevel, TrustTier
from codekavach.core.models.egress import EgressRecord
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.chain import check_chain
from codekavach.privacy.egress.ledger import LedgerError, open_reader


@dataclass(frozen=True, slots=True)
class FailedCheck:
    """A condition of ``[gate]`` the scan does not meet: a closed code and a sentence."""

    code: str
    message: str


def _local_providers(settings: Settings) -> frozenset[str]:
    """The providers that are the client's own, by the configuration."""
    own = {
        name
        for name, provider in settings.llm.providers.items()
        if provider.effective_trust_tier is TrustTier.LOCAL
    }
    return frozenset({*own, settings.llm.local_provider or ""} - {""})


def _below(records: list[EgressRecord], settings: Settings, required: PrivacyLevel) -> int:
    local = _local_providers(settings)
    return sum(
        1
        for record in records
        if record.outcome is EgressOutcome.SENT
        and record.provider not in local
        and not record.level.at_least(required)
    )


def failed_checks(
    settings: Settings, state_dir: Path, scan_id: str, *, asked: int = 0
) -> tuple[FailedCheck, ...]:
    """The conditions of ``[gate]`` that the scan ``scan_id`` does not meet.

    Every condition needs a whole ledger, so one that does not verify, or that holds less than the
    records of the scan say was sent, fails whichever is asked for. ``asked`` is how many requests
    the review counted: a ledger that knows fewer is not whole either.
    """
    gate = settings.gate
    if not (gate.fail_on_blocked_payloads or gate.require_level or gate.fail_on_ledger):
        return ()
    layout = StateLayout(state_dir)
    try:
        reader = open_reader(layout, settings=settings)
        records = list(reader.records(scan_id))
    except (LedgerError, OSError, ValueError):
        return (FailedCheck("ledger_unreadable", "the egress ledger of this scan cannot be read"),)
    chain = check_chain(layout, [scan_id], settings, reader=reader)
    if chain.ok is False:
        return (FailedCheck("ledger_broken", f"the egress ledger does not verify: {chain.detail}"),)
    first = [record for record in records if record.ref_seq is None]
    if len(first) < asked:
        said = "the egress ledger lacks requests of this scan"
        return (FailedCheck("ledger_incomplete", said),)
    found: list[FailedCheck] = []
    blocked = sum(record.outcome is EgressOutcome.BLOCKED for record in first)
    if gate.fail_on_blocked_payloads and blocked:
        found.append(
            FailedCheck("payloads_blocked", f"the egress guard blocked {blocked} payload(s)")
        )
    if gate.require_level is not None and (low := _below(records, settings, gate.require_level)):
        found.append(
            FailedCheck(
                "level_below_required",
                f"{low} payload(s) were sent below the privacy level {gate.require_level}",
            )
        )
    return tuple(found)


__all__ = ["FailedCheck", "failed_checks"]
