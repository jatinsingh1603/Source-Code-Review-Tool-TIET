"""The server audit log: who did what to which resource, allowed or denied.

Owning epic: E32.

Each event is chained to the previous one by SHA-256 (``entry_hash`` covers the previous hash and
the event's fields), so ``verify_audit_chain`` notices an edited or deleted row. Events are written
by one writer thread per database, in transactions of their own, so the chain stays linear and an
audit write never waits on the request transaction that caused it. An event belongs to the
organisation its request acts in (``begin_request`` and ``acting_in``), so an organisation reads
its own events and no other's; one without an organisation belongs to the default one. Details
carry identifiers only, never payload text, source code or credentials.

The columns have a length, which PostgreSQL enforces: a value that does not fit is cut there, and
``detail.in_full`` keeps it, so that a long address never costs the event.

Refused requests and failed sign-ins can be repeated as fast as a client can send them, so they do
not get a row each. For a caller (a failed sign-in: a client address) the same refusal is written
once a minute, and at most ``LISTED_PER_WINDOW`` different ones; the rest are counted, and one
event ``audit.repeated`` says at the end of the minute how many there were. That event is lost when
the process is killed within the minute; the first refusal of each kind is not.
"""

import hashlib
import json
import queue
import threading
import time
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from codekavach.core.log import get_logger
from codekavach.server.auth.throttle import source_of
from codekavach.server.db.engine import Database, as_utc
from codekavach.server.db.models import AuditEvent, SettingRow, column_width, utcnow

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


_POSTGRES_LOCK: Final = "SELECT pg_advisory_xact_lock(hashtext('codekavach.audit'))"
_SQLITE_LOCK: Final = "UPDATE audit_events SET id = id WHERE 0"  # takes the write lock, no row
PASSWORD_ACTIONS: Final = ("auth.", "user.password")
"""Actions whose ``failed`` is a wrong guess, which anybody can repeat."""
WINDOW_SECONDS: Final = 60.0
LISTED_PER_WINDOW: Final = 20
REPEATED_ACTION: Final = "audit.repeated"
IN_FULL: Final = 512
"""How much of a value longer than its column is kept: the client chose it, so not all of it."""
_WIDTHS: Final[dict[str, int]] = {
    name: column_width(AuditEvent, name)
    for name in ("actor", "action", "resource", "outcome", "client")
}


@dataclass
class _Window:
    """The refusals of one caller in the current minute."""

    ends: float
    listed: set[tuple[Any, ...]] = field(default_factory=set)
    omitted: int = 0
    actors: set[str] = field(default_factory=set)
    first: dict[str, Any] = field(default_factory=dict)
    last_at: datetime | None = None


def _repeatable(item: dict[str, Any]) -> bool:
    """Whether a caller without rights can produce events like ``item`` at will."""
    outcome = item["outcome"]
    return outcome in {"denied", "rate_limited"} or (
        outcome == "failed" and str(item["action"]).startswith(PASSWORD_ACTIONS)
    )


class Repeats:
    """Decides which refusals get a row of their own (used by the writer thread only)."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._open: dict[tuple[Any, ...], _Window] = {}

    def admit(self, item: dict[str, Any]) -> bool:
        """Whether ``item`` is written; otherwise it is counted for the summary."""
        if not _repeatable(item):
            return True
        outcome = item["outcome"]
        # The name in a failed sign-in is whatever the client typed; its address is not.
        who = item["actor"] if outcome == "denied" else ""
        window = self._open.setdefault(
            (item["tenant_id"], outcome, who, source_of(item["client"])),
            _Window(ends=self._clock() + WINDOW_SECONDS, first=item),
        )
        reason = (item.get("detail") or {}).get("reason")
        kind = (item["actor"], item["action"], item["resource"], reason)
        if kind not in window.listed and len(window.listed) < LISTED_PER_WINDOW:
            window.listed.add(kind)
            return True
        window.omitted += 1
        if len(window.actors) < 2:
            window.actors.add(item["actor"])
        window.last_at = item["at"]
        return False

    def wait(self) -> float | None:
        """Seconds until the next window ends; ``None`` when none is open."""
        if not self._open:
            return None
        return max(0.0, min(window.ends for window in self._open.values()) - self._clock())

    def ended(self, *, everything: bool = False) -> list[dict[str, Any]]:
        """Close the windows that are over; the summaries of those that left something out."""
        now = self._clock()
        over = [key for key, w in self._open.items() if everything or w.ends <= now]
        summaries = []
        for key in over:
            window = self._open.pop(key)
            if window.omitted:
                actor = next(iter(window.actors)) if len(window.actors) == 1 else "several"
                summaries.append(
                    {**window.first, "at": window.last_at, "actor": actor,
                     "action": REPEATED_ACTION, "resource": "",
                     "detail": {"events": window.omitted, "seconds": int(WINDOW_SECONDS)}}
                )  # fmt: skip
        return summaries


class _Writer:
    """Appends queued events to one database, in order."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._repeats = Repeats()
        self._thread = threading.Thread(target=self._run, name="codekavach-audit", daemon=True)
        self._thread.start()

    def put(self, item: dict[str, Any]) -> None:
        self._queue.put(item)

    def join(self) -> None:
        self._queue.join()

    def stop(self) -> None:
        """Write what is queued and every open summary, then end the thread."""
        self._queue.put(None)
        self._thread.join()

    def _run(self) -> None:
        while True:
            try:
                item = self._queue.get(timeout=self._repeats.wait())
            except queue.Empty:
                self._write_all(self._repeats.ended())
                continue
            try:
                if item is None:
                    self._write_all(self._repeats.ended(everything=True))
                    return
                # Before admitting: a caller's next refusal may be the first of a new minute.
                self._write_all(self._repeats.ended())
                if self._repeats.admit(item):
                    self._write_all([item])
            finally:
                self._queue.task_done()

    def _write_all(self, items: list[dict[str, Any]]) -> None:
        for item in items:
            try:
                self._write(item)
            except Exception as error:  # noqa: BLE001 - the writer must survive a bad event
                _log.error("audit_write_failed", error_type=type(error).__name__)

    def _write(self, item: dict[str, Any]) -> None:
        with self._db.transaction() as session:
            # A worker process appends to the same chain: one writer at a time reads its end.
            postgres = self._db.engine.dialect.name == "postgresql"
            session.execute(text(_POSTGRES_LOCK if postgres else _SQLITE_LOCK))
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


def _fitting(item: dict[str, Any]) -> dict[str, Any]:
    """``item`` with each text cut to its column; what was cut stands in ``detail.in_full``."""
    cut = {}
    for name, width in _WIDTHS.items():
        # PostgreSQL stores no NUL character; a client can send one in a user name or an address.
        value = str(item[name]).replace("\0", "\N{REPLACEMENT CHARACTER}")
        if len(value) > width:
            cut[name] = value[:IN_FULL]
        item[name] = value[:width]
    if cut:
        item["detail"] = {**item["detail"], "in_full": cut}
    return item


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
        _fitting({
            "at": (at or utcnow()).replace(microsecond=0),
            "actor": actor,
            "action": action,
            "resource": resource,
            "outcome": outcome,
            "client": client,
            "detail": detail or {},
            "tenant_id": tenant_id,
        })
    )  # fmt: skip


def flush(db: Database) -> None:
    """Wait until every queued event of ``db`` is written."""
    _writer(db).join()


def close(db: Database) -> None:
    """Write what is queued and end the writer of ``db`` (the server stops)."""
    with _writers_lock:
        found = _writers.pop(id(db), None)
    if found is not None:
        found.stop()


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
