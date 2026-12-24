"""Health checks and conformance runs of providers: run, kept and shown with their ledger entries.

Owning epic: E32.

Both send the constant payloads of ``codekavach.privacy.egress.probe`` with the key of the asking
organisation, through the egress transport (I1). A row keeps reason codes, counts and the id its
ledger entries were written under; that id leads from a check on the page to what was sent. The
ledger of all checks is ``<home>/probes``, one for the server: an organisation reads the entries of
its own rows only, and what was sent is the same synthetic text for everybody.
"""

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.core.log import get_logger
from codekavach.privacy.egress.ledger import LedgerError, open_reader
from codekavach.privacy.egress.probe import probe_scan_id
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import ProviderCheck
from codekavach.server.provider_keys import load_server_settings, opened
from codekavach.server.providers import test_provider
from codekavach.server.state import new_id

if TYPE_CHECKING:
    from pathlib import Path

    from codekavach.server.state import ServerState

_log = get_logger("codekavach.server.provider_checks")
HEALTH: Final = "health"
CONFORMANCE: Final = "conformance"
KEPT: Final = 20  # of each kind, for each provider of an organisation


def ledger_dir(state: "ServerState") -> "Path":
    """The state directory whose ledger records every check of this server."""
    return state.config.home_dir / "probes"


def _shown(row: ProviderCheck) -> dict[str, Any]:
    return {
        "id": row.id,
        "provider": row.provider_id,
        "kind": row.kind,
        "ok": row.ok,
        "at": as_utc(row.at),
        "by": row.actor,
        **row.result,
    }


def _keep(  # noqa: PLR0917 - the columns of one row
    state: "ServerState",
    tenant_id: str,
    provider_id: str,
    kind: str,
    actor: str,
    ledger_id: str,
    ok: bool,
    result: dict[str, Any],
) -> dict[str, Any]:
    with state.db.transaction() as session:
        row = ProviderCheck(
            id=new_id("chk"), tenant_id=tenant_id, provider_id=provider_id[:64], kind=kind,
            ok=ok, result=result, ledger_id=ledger_id, actor=actor[:128],
        )  # fmt: skip
        session.add(row)
        session.flush()
        old = session.scalars(
            select(ProviderCheck)
            .where(
                ProviderCheck.tenant_id == tenant_id,
                ProviderCheck.provider_id == provider_id,
                ProviderCheck.kind == kind,
            )
            .order_by(ProviderCheck.at.desc())
            .offset(KEPT)
        )
        for item in old:
            session.delete(item)
        return _shown(row)


def check_health(
    state: "ServerState", *, tenant_id: str, provider_id: str, model: str | None, actor: str
) -> dict[str, Any]:
    """Send one probe and keep the outcome; the answer of ``test_provider`` and the check's id."""
    ledger_id = probe_scan_id()
    with opened(state, tenant_id, state.provider_overrides()) as live:
        settings = load_server_settings(state, live)
        found = test_provider(provider_id, settings, model, ledger_dir(state), ledger_id)
    if provider_id not in settings.llm.providers:
        return found  # nothing was asked, so there is nothing to keep
    kept = _keep(state, tenant_id, provider_id, HEALTH, actor, ledger_id, found["ok"], {
        name: found.get(name) for name in ("latency_ms", "model", "message", "hint", "ledger_seq")
    })  # fmt: skip
    return {**found, "check_id": kept["id"], "at": kept["at"]}


def check_conformance(
    state: "ServerState", *, tenant_id: str, provider_id: str, model: str | None, actor: str
) -> dict[str, Any] | None:
    """Run every conformance check and keep the result; ``None`` for an unknown provider."""
    from codekavach.llm.providers import conformance  # noqa: PLC0415

    with opened(state, tenant_id, state.provider_overrides()) as live:
        settings = load_server_settings(state, live)
        if provider_id not in settings.llm.providers:
            return None
        where = ledger_dir(state)
        where.mkdir(parents=True, exist_ok=True)
        report = conformance.check_conformance(provider_id, settings, model=model, state_dir=where)
    result = {
        "model": report.model,
        "latency_ms": report.latency_ms,
        "passed": report.count("passed"),
        "failed": report.count("failed"),
        "skipped": report.count("skipped"),
        "checks": [
            {"id": check.id, "status": check.status, "reason": check.reason}
            for check in report.checks
        ],
    }
    return _keep(state, tenant_id, provider_id, CONFORMANCE, actor, report.scan_id, report.ok,
                 result)  # fmt: skip


def latest(session: Session, tenant_id: str, known: Sequence[str]) -> list[dict[str, Any]]:
    """The last check of each kind for each provider of ``known``, newest first."""
    rows = session.scalars(
        select(ProviderCheck)
        .where(ProviderCheck.tenant_id == tenant_id, ProviderCheck.provider_id.in_(known))
        .order_by(ProviderCheck.at.desc())
    )
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        seen.setdefault((row.provider_id, row.kind), _shown(row))
    return list(seen.values())


def ledger_entries(
    state: "ServerState", session: Session, tenant_id: str, check_id: str
) -> list[dict[str, Any]] | None:
    """What the check wrote to the egress ledger, or ``None`` when there is no such check."""
    row = session.get(ProviderCheck, check_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    try:
        reader = open_reader(ledger_dir(state), settings=load_server_settings(state, {}))
        return [
            {
                "seq": record.seq,
                "at": record.timestamp,
                "provider": record.provider,
                "model": record.model,
                "outcome": str(record.outcome.value),
                "block_code": record.block_code,
                "level": str(record.level.value),
                "tokens_prompt": int(record.token_counts.prompt),
                "tokens_completion": record.token_counts.completion,
                "payload_hash": record.payload_hash,
                "entry_hash": record.entry_hash,
                "prev_hash": record.prev_hash,
                "payload": text.expose()
                if (text := reader.payload_text(record.payload_hash)) is not None
                else None,
            }
            for record in reader.records(row.ledger_id)
        ]
    except (LedgerError, OSError) as error:
        _log.warning("provider_check_ledger_unreadable", error_type=type(error).__name__)
        return []
