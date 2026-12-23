"""The server audit log: who did what to which resource, allowed or denied.

Owning epic: E32.

Each event is chained to the previous one by SHA-256 (``entry_hash`` covers the previous hash and
the event's fields), so ``verify_audit_chain`` notices an edited or deleted row. Events are written
by one writer thread per database, in transactions of their own, so the chain stays linear and an
audit write never waits on the request transaction that caused it. An event belongs to the
organisation its request acts in (``begin_request`` and ``acting_in``), so an organisation reads
its own events and no other's; one without an organisation belongs to the default one. Details
carry identifiers only, never payload text, source code or credentials.
"""

import hashlib
import json
import queue
import threading
from contextvars import ContextVar
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.core.log import get_logger
from codekavach.server.db.engine import Database, as_utc
from codekavach.server.db.models import AuditEvent, SettingRow, utcnow

GENESIS = "0" * 64
ANCHOR_KEY = "audit_anchor"
"""Setting that holds the ``prev_hash`` of the oldest event a retention sweep kept."""
_log = get_logger("codekavach.server.audit")
# A mutable cell, not a plain value: a dependency runs in a worker thread with a copy of the
# request's context, so a value it set would be lost, but the cell it fills is the same object.
_acting: ContextVar[list[str | None] | None] = ContextVar("codekavach_audit_tenant", default=None)
_writers: dict[int, "_Writer"] = {}
_writers_lock = threading.Lock()


def _digest(prev_hash: str, event: AuditEvent) -> str:
    at = as_utc(event.at)
    fields: dict[str, Any] = {
        "prev": prev_hash,
        "at": at.isoformat() if at else "",
        "actor": event.actor,
        "action": event.action,
        "resource": event.resource,
        "outcome": event.outcome,
        "detail": event.detail,
    }
    if event.tenant_id is not None:  # only then, so events written before tenancy still verify
        fields["tenant"] = event.tenant_id
    body = json.dumps(
        fields,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class _Writer:
    """Appends queued events to one database, in order."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._thread = threading.Thread(target=self._run, name="codekavach-audit", daemon=True)
        self._thread.start()

    def put(self, item: dict[str, Any]) -> None:
        self._queue.put(item)

    def join(self) -> None:
        self._queue.join()

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            try:
                self._write(item)
            except Exception as error:  # noqa: BLE001 - the writer must survive a bad event
                _log.error("audit_write_failed", error_type=type(error).__name__)
            finally:
                self._queue.task_done()

    def _write(self, item: dict[str, Any]) -> None:
        with self._db.transaction() as session:
            last = session.scalars(
                select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1)
            ).first()
            prev = last.entry_hash if last is not None else GENESIS
            event = AuditEvent(prev_hash=prev, **item)
            event.entry_hash = _digest(prev, event)
            session.add(event)


def _writer(db: Database) -> _Writer:
    with _writers_lock:
        found = _writers.get(id(db))
        if found is None:
            found = _Writer(db)
            _writers[id(db)] = found
        return found


def begin_request() -> None:
    """Start a request with no organisation known yet (called by the middleware)."""
    _acting.set([None])


def acting_in(tenant_id: str) -> None:
    """The current request acts in ``tenant_id``: its events belong to that organisation."""
    cell = _acting.get()
    if cell is not None:
        cell[0] = tenant_id


def record(
    db: Database,
    *,
    actor: str,
    action: str,
    resource: str = "",
    outcome: str = "allowed",
    client: str = "",
    detail: dict[str, Any] | None = None,
    at: datetime | None = None,
    tenant_id: str | None = None,
) -> None:
    """Queue one event for the database's audit writer; the tenant is covered by the hash.

    Without ``tenant_id`` the event belongs to the organisation the request acts in.
    """
    if tenant_id is None:
        cell = _acting.get()
        tenant_id = cell[0] if cell is not None else None
    _writer(db).put(
        {
            "at": (at or utcnow()).replace(microsecond=0),
            "actor": actor,
            "action": action,
            "resource": resource,
            "outcome": outcome,
            "client": client,
            "detail": detail or {},
            "tenant_id": tenant_id,
        }
    )


def flush(db: Database) -> None:
    """Wait until every queued event of ``db`` is written."""
    _writer(db).join()


def verify_audit_chain(session: Session) -> tuple[bool, int]:
    """``(intact, events checked)``; a broken link or a changed row makes it ``False``."""
    anchor = session.get(SettingRow, ANCHOR_KEY)
    prev = str(anchor.value.get("prev_hash", GENESIS)) if anchor is not None else GENESIS
    count = 0
    for event in session.scalars(select(AuditEvent).order_by(AuditEvent.id)):
        if event.prev_hash != prev or _digest(prev, event) != event.entry_hash:
            return False, count
        prev = event.entry_hash
        count += 1
    return True, count
