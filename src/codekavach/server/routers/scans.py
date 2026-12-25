"""Routes ``/scans``: status, live events, cancel, findings, privacy, ledger, reports, sync.

Owning epic: E32.

A scan row is created by ``POST /projects/{id}/scans`` and run by the job runner. ``/events`` is a
server-sent event stream that resumes from ``Last-Event-ID``. ``/privacy`` and ``/ledger`` read the
scan's egress ledger; the payload text and the original slice of ``/ledger/{seq}`` need
``privacy:read_original`` (auditor, admin) and every such read is audited with the entry number
only. ``/reports/{fmt}`` renders through the installed renderers and re-renders after triage.
"""

import hashlib
import hmac
import json
import re
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.config.errors import ConfigError
from codekavach.config.snapshot import with_scanned_providers
from codekavach.core.log import get_logger
from codekavach.core.store.layout import StateLayout, StateLayoutError
from codekavach.ingest.sources.git import check_ref
from codekavach.privacy.chain import EXPECTED_ENTRY_MISSING, ChainCheck
from codekavach.server import audit, notices
from codekavach.server.auth.dependencies import (
    Principal,
    SessionDep,
    StateDep,
    client_of,
    require,
)
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import FindingRow, Project, ReportArtefact, ScanRow, Tenant, utcnow
from codekavach.server.db.tenancy import DEFAULT_TENANT, tenant_of, visible, where_visible
from codekavach.server.errors import ApiError, not_found
from codekavach.server.events import stream
from codekavach.server.finding_query import FindingFilters, list_findings
from codekavach.server.insights import whole_project
from codekavach.server.jobs.reports import ReportTask, TooManyRendersError
from codekavach.server.provider_keys import check_offered, holds_key
from codekavach.server.rbac import Permission
from codekavach.server.reports import (
    ALIASES,
    LABELS,
    MEDIA_TYPES,
    Audience,
    apply_statuses,
    available_formats,
    is_fresh,
    render,
    render_delta,
    render_manifest,
    report_file,
    scan_label,
)
from codekavach.server.results import (
    SEVERITY_ORDER,
    ScanPaths,
    ScanResults,
    every_stage_worked,
    load_scan_settings,
    read_access_map,
    read_discoveries,
    read_findings,
    settled_and_change,
    with_chain_status,
)
from codekavach.server.schemas import GithubSyncBody, ScanCreate
from codekavach.server.state import ServerState, new_id
from codekavach.server.vault_access import (
    locked,
    passphrase_required,
    passphrase_to_start,
    passphrase_wrong,
    unlocked,
)

router = APIRouter(tags=["scans"])
ReadDep = Depends(require(Permission.read))
RunDep = Depends(require(Permission.scan_run))
LedgerDep = Depends(require(Permission.ledger_read))
OriginalDep = Depends(require(Permission.original_read))
_log = get_logger("codekavach.server.scans")
ReportDep = Depends(require(Permission.report_read))
SyncDep = Depends(require(Permission.sync))
LEVELS: Final = ("L0", "L1", "L2", "L3", "L4")
# Providers that run on this machine: a scan with one of them has a meaningful time estimate.
LOCAL_PROVIDERS: Final = frozenset({"mock", "replay", "none", ""})
_settings_cache: dict[str, Any] = {}
_cache_lock = threading.Lock()


_record_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def _scan_record(row: ScanRow) -> dict[str, Any]:
    """The core scan record (``scan.json``) of a finished scan; ``{}`` when absent."""
    if not row.workspace:
        return {}
    path = ScanPaths(Path(row.workspace)).scan_json
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return {}
    with _cache_lock:
        cached = _record_cache.get(row.id)
    if cached is not None and cached[0] == mtime:
        return cached[1]
    try:
        import json  # noqa: PLC0415

        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    record = record if isinstance(record, dict) else {}
    with _cache_lock:
        _record_cache[row.id] = (mtime, record)
    return record


def scan_engines(row: ScanRow) -> list[dict[str, Any]]:
    """The analysers the pipeline ran (its ``analyse-*`` stages) and how each ended."""
    stages = _scan_record(row).get("stages") or []
    return [
        {"id": str(stage["name"]).removeprefix("analyse-"), "status": stage.get("status")}
        for stage in stages
        if isinstance(stage, dict) and str(stage.get("name", "")).startswith("analyse-")
    ]


def eta_seconds(row: ScanRow) -> int | None:
    """Seconds left, from the elapsed time and the progress of a running scan."""
    started = as_utc(row.started_at)
    if row.status != "running" or started is None or row.progress < 5:
        return None
    if row.send and row.provider not in LOCAL_PROVIDERS:
        # A remote model answers in seconds to minutes per request: a figure extrapolated from
        # the local stages would be wrong by an order of magnitude, so none is given.
        return None
    elapsed = (utcnow() - started).total_seconds()
    return max(0, int(elapsed * (100 - row.progress) / row.progress))


def scan_json(row: ScanRow, project: Project | None = None) -> dict[str, Any]:
    """The JSON of a scan row (``project`` adds the mode and ref of its source)."""
    counts = {name: int((row.counts or {}).get(name, 0)) for name in SEVERITY_ORDER}
    privacy = with_chain_status(row.privacy or {})
    record = _scan_record(row)
    # What was scanned, before what the project is set to now; a tag has no branch.
    ref = record.get("git_branch") or (project.source_ref if project is not None else None)
    from_git = project is not None and project.source_type in {"git", "github"}
    return {
        "id": row.id,
        "project_id": row.project_id,
        "status": row.status,
        "stage": row.stage,
        "progress": row.progress,
        "created_at": as_utc(row.created_at),
        "started_at": as_utc(row.started_at),
        "finished_at": as_utc(row.finished_at),
        "privacy_level": row.privacy_level,
        "provider": row.provider,
        "model": row.model,
        "send": row.send,
        "rules": row.rules or [],
        "counts": counts,
        "findings_total": sum(counts.values()),
        "files": row.files,
        "lines": row.lines,
        "languages": row.languages or [],
        "error": row.error,
        "core_scan_id": row.core_scan_id,
        "mode": "diff" if row.is_diff else "branch" if from_git else "full",
        # What a diff scan was compared with: an earlier scan, or a branch, tag or commit.
        "diff": {"scan_id": row.base_scan_id, "ref": row.base_ref} if row.is_diff else None,
        # How many findings the change introduced or exposed, and how many existed before it.
        "change": dict((record.get("summary") or {}).get("by_change") or []) or None,
        "ref": ref,
        "commit": record.get("git_commit"),
        "payloads": privacy.get("payloads") if privacy else None,
        "engines": scan_engines(row),
        "eta_seconds": eta_seconds(row),
        "duration_seconds": (
            int((as_utc(row.finished_at) - as_utc(row.started_at)).total_seconds())  # type: ignore[operator]
            if row.finished_at is not None and row.started_at is not None
            else None
        ),
        # what the reader must know about the model review: [{code, message}]
        "notices": privacy.get("notices") or [],
        "privacy_summary": {
            key: privacy.get(key)
            for key in (
                "payloads", "blocked", "chain_ok", "chain_status", "zero_leak", "tokens_sent",
                "bytes_sent", "lines_sent", "privacy_score",
            )
        }
        if privacy
        else None,
    }  # fmt: skip


def _diff_base(
    session: Session, project: Project, body: ScanCreate
) -> tuple[str | None, str | None]:
    """``(scan id, git ref)`` a diff scan is compared with, one of them; both null otherwise."""
    if body.mode == "full":
        if body.diff_ref is not None:
            raise ApiError(400, "diff_mode_required", "diff_ref is the base of a diff scan",
                           hint="send mode as diff")  # fmt: skip
        return None, None
    if body.diff_ref is not None:
        if project.source_type not in {"git", "github", "path"}:
            raise ApiError(400, "diff_ref_unavailable", "the project's source has no git history",
                           hint="leave diff_ref out to compare with the latest full "
                                "scan")  # fmt: skip
        try:
            return None, check_ref(body.diff_ref)
        except ValueError:
            raise ApiError(400, "diff_ref_invalid", "the base is not a plain branch, tag or "
                           "commit name") from None  # fmt: skip
    base = session.scalars(
        whole_project(select(ScanRow))
        .where(ScanRow.project_id == project.id, ScanRow.status == "completed")
        .order_by(ScanRow.finished_at.desc())
    ).first()
    if base is None:
        raise ApiError(409, "no_full_scan", "a diff scan needs a completed full scan of the "
                       "project to compare with", hint="run a full scan first")  # fmt: skip
    return base.id, None


def start_scan(
    state: ServerState,
    session: Session,
    project: Project,
    body: ScanCreate,
    principal: Principal,
    client: str,
    *,
    scan_id: str | None = None,
    options: Mapping[str, object] | None = None,
) -> dict[str, Any]:
    """Create the scan row, commit it and queue the job.

    The GitHub App chooses ``scan_id`` itself, because it fills the workspace first, and adds
    ``options`` to those of the request (``results.scan_options``).
    """
    defaults = state.get_settings()
    provider = body.provider or str(defaults.get("default_provider") or "mock")
    level = body.privacy_level or str(defaults.get("default_privacy_level") or "L3")
    if level not in LEVELS:
        raise ApiError(400, "invalid_level", f"unknown privacy level {level}")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", provider):
        raise ApiError(400, "invalid_provider", "the provider id is not valid")
    check_offered(state, project.tenant_id, provider)
    passphrase = passphrase_to_start(
        session.get(Tenant, project.tenant_id or DEFAULT_TENANT), state.config
    )
    send = body.send if body.send is not None else bool(defaults.get("send_by_default", True))
    # The server's default model goes with the server's key, not with one the organisation saved.
    fallback = provider == defaults.get("default_provider") and not holds_key(
        session, project.tenant_id, provider
    )
    base_scan_id, base_ref = _diff_base(session, project, body)
    scan_id = scan_id or new_id("scn")
    row = ScanRow(
        id=scan_id,
        project_id=project.id,
        tenant_id=project.tenant_id,
        status="queued",
        privacy_level=level,
        provider=provider,
        model=body.model or (defaults.get("default_model") if fallback else None),
        send=send,
        rules=list(body.rules or []),
        base_scan_id=base_scan_id,
        base_ref=base_ref,
        workspace=str(state.config.scans_dir / scan_id),
        created_by=principal.user_id,
    )  # fmt: skip
    Path(str(row.workspace)).mkdir(parents=True, exist_ok=True)
    asked = body.model_dump(include={"review_limit", "discovery_limit"}, exclude_none=True)
    asked |= options or {}
    if asked:
        ScanPaths(Path(str(row.workspace))).options_json.write_text(
            json.dumps(asked), encoding="utf-8"
        )
    session.add(row)
    session.commit()
    audit.record(state.db, actor=principal.username, action="scan.create", resource=scan_id,
                 client=client,
                 detail={"project": project.id, "provider": provider, "level": level,
                         "send": send, "mode": body.mode})  # fmt: skip
    state.hub.log(scan_id).append(
        "log", {"level": "info", "message": f"Scan queued for {project.name}"}
    )
    state.runner.submit(scan_id, passphrase)
    return scan_json(row, project)


def get_scan_row(session: Session, scan_id: str) -> ScanRow:
    """The row of ``scan_id``; 404 when unknown."""
    row = session.get(ScanRow, scan_id)
    if row is None or not visible(session, row):
        raise not_found("scan")
    return row


def _completed(row: ScanRow) -> tuple[ScanPaths, str]:
    if row.status != "completed" or not row.core_scan_id or not row.workspace:
        raise ApiError(409, "scan_not_completed", "the scan has not completed")
    return ScanPaths(Path(row.workspace)), row.core_scan_id


def _scan_settings(state: ServerState, row: ScanRow, paths: ScanPaths) -> Any:
    """The settings a completed scan ran with, read once per scan."""
    with _cache_lock:
        settings = _settings_cache.get(row.id)
    if settings is None:
        settings = with_scanned_providers(
            load_scan_settings(paths, state.config.home_dir, state.passphrase_env),
            StateLayout(paths.state_dir).snapshot_path(str(row.core_scan_id)),
        )
        with _cache_lock:
            _settings_cache[row.id] = settings
    return settings


def scan_results(state: ServerState, row: ScanRow) -> ScanResults:
    """The results reader of a completed scan (settings cached per scan).

    What it reads without the organisation's vault passphrase stays readable whatever passphrase
    the request carries: a dashboard sends the one it was given for another scan as well.
    """
    paths, core_id = _completed(row)
    settings = _scan_settings(state, row, paths)
    return ScanResults(paths, core_id, unlocked(settings, paths.state_dir) or settings)


def scan_payloads(state: ServerState, row: ScanRow, purpose: str) -> ScanResults:
    """The results reader for a route that opens payloads.

    Raises:
        ApiError: the organisation holds the vault passphrase and the request came without it, or
            with another one.
    """
    paths, core_id = _completed(row)
    settings = unlocked(_scan_settings(state, row, paths), paths.state_dir)
    if settings is None:
        raise passphrase_wrong()
    if locked(settings):
        raise passphrase_required(purpose)
    return ScanResults(paths, core_id, settings)


def scan_frameworks(state: ServerState, row: ScanRow | None) -> tuple[str, ...] | None:
    """The compliance frameworks the reports of a scan show; None for the default selection."""
    if row is None or row.status != "completed" or not row.workspace:
        return None
    try:
        settings = _scan_settings(state, row, ScanPaths(Path(row.workspace)))
    except (ConfigError, StateLayoutError, OSError, ValueError):
        # The page still opens when the scan's own settings cannot be read any more.
        return None
    return tuple(str(item.value) for item in settings.reporting.compliance)


def finding_map(session: Session, scan_id: str) -> dict[str, str]:
    """Candidate id to finding id for one scan."""
    mapping: dict[str, str] = {}
    for row in session.scalars(select(FindingRow).where(FindingRow.scan_id == scan_id)):
        for candidate in (row.data or {}).get("provenance", {}).get("candidate_ids", []) or []:
            mapping[str(candidate)] = row.id
    return mapping


@router.get("/scans", dependencies=[ReadDep])
def list_scans(
    session: SessionDep, project_id: str | None = None, limit: int = 200
) -> list[dict[str, Any]]:
    """Scans, newest first, optionally of one project."""
    query = select(ScanRow).order_by(ScanRow.created_at.desc()).limit(max(1, min(limit, 1000)))
    query = where_visible(session, query, ScanRow)
    if project_id:
        query = query.where(ScanRow.project_id == project_id)
    known = where_visible(session, select(Project), Project)
    projects = {project.id: project for project in session.scalars(known)}
    return [scan_json(row, projects.get(row.project_id)) for row in session.scalars(query)]


@router.get("/scans/{scan_id}", dependencies=[ReadDep])
def get_scan(scan_id: str, session: SessionDep) -> dict[str, Any]:
    """One scan."""
    row = get_scan_row(session, scan_id)
    project = session.get(Project, row.project_id)
    data = scan_json(row, project)
    data["project_name"] = project.name if project else None
    return data


@router.delete("/scans/{scan_id}")
def delete_scan(
    scan_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = Depends(require(Permission.project_write)),
) -> dict[str, Any]:
    """Delete a finished scan and its workspace."""
    import shutil  # noqa: PLC0415

    row = get_scan_row(session, scan_id)
    if row.status in {"queued", "running"}:
        raise ApiError(409, "scan_active", "cancel the scan before deleting it")
    if row.workspace:
        shutil.rmtree(row.workspace, ignore_errors=True)
    state.hub.forget(scan_id)
    session.delete(row)
    audit.record(state.db, actor=principal.username, action="scan.delete", resource=scan_id,
                 client=client_of(request))  # fmt: skip
    return {"ok": True}


@router.get("/scans/{scan_id}/events", dependencies=[ReadDep])
async def scan_events(scan_id: str, request: Request, state: StateDep) -> StreamingResponse:
    """Server-sent events: ``stage``, ``progress``, ``log``, ``finding``, ``done``."""
    with state.db.transaction() as session:
        session.info["request"] = request  # without it the tenant check has nobody to check
        get_scan_row(session, scan_id)
    header = request.headers.get("last-event-id") or request.query_params.get("last_event_id")
    last_id = int(header) if header and header.isdigit() else 0
    frames = stream(
        state.hub.log(scan_id), last_id=last_id, is_disconnected=request.is_disconnected
    )
    return StreamingResponse(
        frames,
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@router.get("/scans/{scan_id}/log", dependencies=[ReadDep])
def scan_log(scan_id: str, state: StateDep, session: SessionDep) -> list[dict[str, Any]]:
    """Every event of the scan so far (the non-streaming form of ``/events``)."""
    get_scan_row(session, scan_id)
    return [
        {"id": event.id, "type": event.type, "data": event.data}
        for event in state.hub.log(scan_id).all()
    ]


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(
    scan_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = RunDep,
) -> dict[str, Any]:
    """Cancel a queued or running scan."""
    row = get_scan_row(session, scan_id)
    if row.status not in {"queued", "running"}:
        raise ApiError(409, "scan_not_active", f"the scan is already {row.status}")
    if not state.runner.cancel(scan_id):
        row.status, row.finished_at = "cancelled", utcnow()
        state.hub.log(scan_id).append("done", {"status": "cancelled", "error": None})
    audit.record(state.db, actor=principal.username, action="scan.cancel", resource=scan_id,
                 client=client_of(request))  # fmt: skip
    session.refresh(row)
    return scan_json(row, session.get(Project, row.project_id))


@router.get("/scans/{scan_id}/findings")
def scan_findings(
    scan_id: str,
    response: Response,
    state: StateDep,
    session: SessionDep,
    severity: str | None = None,
    status: str | None = None,
    cwe: str | None = None,
    q: str | None = None,
    engine: str | None = None,
    path: str | None = None,
    language: str | None = None,
    verdict: str | None = None,
    level: str | None = None,
    owasp: str | None = None,
    assignee: str | None = None,
    baseline_state: str | None = None,
    baseline: str | None = None,
    offset: int = 0,
    limit: int | None = None,
    principal: Any = ReadDep,
) -> list[dict[str, Any]]:
    """The findings of a scan, most severe first, filtered; the total is in ``X-Total-Count``."""
    get_scan_row(session, scan_id)
    filters = FindingFilters(
        severity=severity, status=status, cwe=cwe, q=q, engine=engine, path=path,
        language=language, verdict=verdict, level=level, owasp=owasp, assignee=assignee,
        baseline_state=baseline_state,
    )  # fmt: skip
    page = list_findings(session, [scan_id], filters, settings=state.get_settings(),
                         offset=offset, limit=limit, baseline=baseline,
                         me=principal.username,
                         frameworks_of=lambda scan: scan_frameworks(state, scan))  # fmt: skip
    response.headers["X-Total-Count"] = str(page["total"])
    response.headers["X-Offset"] = str(page["offset"])
    response.headers["X-Limit"] = str(page["limit"])
    items: list[dict[str, Any]] = page["items"]
    return items


@router.get("/scans/{scan_id}/discoveries", dependencies=[ReadDep])
def scan_discoveries(scan_id: str, state: StateDep, session: SessionDep) -> dict[str, Any]:
    """What the model suggested where no rule fired: unconfirmed, and never a finding."""
    row = get_scan_row(session, scan_id)
    paths, core_id = _completed(row)
    settings = _scan_settings(state, row, paths)
    return read_discoveries(paths, core_id, planned=settings.llm.discovers)


@router.get("/scans/{scan_id}/suppressions", dependencies=[ReadDep])
def scan_suppressions(scan_id: str, session: SessionDep) -> dict[str, Any]:
    """The suppressed and known findings of a scan: who, why and until when.

    ``change`` says what a diff scan was compared with and what came of it. An entry without effect
    is listed too, with the reason; ``problems`` names entries that match no finding at all.
    """
    row = get_scan_row(session, scan_id)
    paths, core_id = _completed(row)
    query = (
        select(FindingRow)
        .where(FindingRow.scan_id == row.id)
        .order_by(FindingRow.severity_rank.desc(), FindingRow.path, FindingRow.line)
    )
    return settled_and_change(session.scalars(query), paths.state_dir, core_id)


@router.get("/scans/{scan_id}/access-map", dependencies=[ReadDep])
def scan_access_map(scan_id: str, state: StateDep, session: SessionDep) -> dict[str, Any]:
    """Every web route of the project, what guards it and whether its record is checked."""
    row = get_scan_row(session, scan_id)
    paths, core_id = _completed(row)
    native = _scan_settings(state, row, paths).engines.native
    return read_access_map(paths, core_id, enabled=native.authz)


def privacy_extras(state: ServerState, row: ScanRow) -> dict[str, Any]:
    """Byte and line figures for a scan stored before they were recorded."""
    data = dict(row.privacy or {})
    if "bytes_sent" in data:
        return {}
    results = scan_results(state, row)
    extra = {"bytes_sent": 0, "lines_sent": 0, "bytes_recorded": 0, "lines_recorded": 0}
    for record in results.records():
        outcome = str(record.outcome.value)
        size = results.payload_size(record.payload_hash) or (0, 0)
        if outcome == "sent":
            extra["bytes_sent"] += size[0]
            extra["lines_sent"] += size[1]
        elif outcome == "not_sent_dry_run":
            extra["bytes_recorded"] += size[0]
            extra["lines_recorded"] += size[1]
    row.privacy = {**data, **extra}
    return extra


@router.get("/scans/{scan_id}/privacy", dependencies=[LedgerDep])
def scan_privacy(scan_id: str, state: StateDep, session: SessionDep) -> dict[str, Any]:
    """The privacy summary of a completed scan."""
    row = get_scan_row(session, scan_id)
    _completed(row)
    privacy_extras(state, row)
    data = dict(with_chain_status(row.privacy or {}))
    data.setdefault("level", row.privacy_level)
    data["provider"] = data.get("provider") or row.provider
    data["model"] = row.model or data.get("model")
    data["send"] = row.send
    data["repo_bytes"] = repo_bytes(row)
    data["lines_total"] = row.lines
    data["later_reviews"] = scan_results(state, row).review_egress()
    data["score_parts"] = [
        {"label": item.get("name"), "value": item.get("value"), "kind": item.get("kind")}
        for item in data.get("score_components") or []
        if isinstance(item, dict)
    ]
    return data


def repo_bytes(row: ScanRow) -> int | None:
    """Total size of the scanned copy of the code (the state directory excluded)."""
    if not row.workspace:
        return None
    source = ScanPaths(Path(row.workspace)).source
    if not source.is_dir():
        return None
    total = 0
    for item in source.rglob("*"):
        if ".codekavach" in item.parts or ".git" in item.parts:
            continue
        try:
            if item.is_file() and not item.is_symlink():
                total += item.stat().st_size
        except OSError:
            continue
    return total


def _ledger_filter(
    entries: list[dict[str, Any]],
    q: str | None,
    outcome: str | None,
    provider: str | None,
    finding_id: str | None,
) -> list[dict[str, Any]]:
    wanted = {item.strip() for item in (outcome or "").split(",") if item.strip()}
    needle = (q or "").strip().lower()
    found = []
    for entry in entries:
        if wanted and entry["outcome"] not in wanted:
            continue
        if provider and entry["provider"] != provider:
            continue
        if finding_id and entry["finding_id"] != finding_id:
            continue
        if needle:
            haystack = " ".join(
                str(entry.get(key) or "")
                for key in ("seq", "payload_hash", "entry_hash", "candidate_id", "finding_id",
                            "provider", "model", "task", "outcome", "block_code")
            ).lower()  # fmt: skip
            if needle not in haystack:
                continue
        found.append(entry)
    return found


@router.get("/scans/{scan_id}/ledger")
def scan_ledger(
    scan_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    q: str | None = None,
    outcome: str | None = None,
    provider: str | None = None,
    finding_id: str | None = None,
    offset: int = 0,
    limit: int | None = None,
    format: str = "json",  # noqa: A002 - the documented query parameter
    principal: Any = LedgerDep,
) -> Any:
    """The egress ledger entries (metadata and hashes, no payload text), paged and filtered.

    ``format=jsonl`` downloads the matching entries as JSON Lines, one record per line.
    """
    row = get_scan_row(session, scan_id)
    results = scan_results(state, row)
    entries = _ledger_filter(
        results.ledger_rows(finding_map(session, scan_id)), q, outcome, provider, finding_id
    )
    if format == "jsonl":
        audit.record(state.db, actor=principal.username, action="privacy.export_ledger",
                     resource=scan_id, client=client_of(request),
                     detail={"entries": len(entries)})  # fmt: skip
        body = "".join(json.dumps(entry, default=str, sort_keys=True) + "\n" for entry in entries)
        return Response(
            body,
            media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="ledger-{scan_id}.jsonl"'},
        )
    if format != "json":
        raise ApiError(400, "invalid_format", "format is json or jsonl")
    total = len(entries)
    start = max(0, offset)
    size = max(total, 1) if limit is None else max(1, min(limit, 1000))
    page = entries[start : start + size]
    return {
        "scan_id": scan_id,
        "count": len(page),
        "total": total,
        "offset": start,
        "limit": size,
        # A response record names its request's payload; count each payload once.
        "bytes_total": sum(
            int(entry.get("bytes") or 0) for entry in entries if entry.get("ref_seq") is None
        ),
        "entries": page,
    }


@router.get("/scans/{scan_id}/ledger/{seq}")
def scan_ledger_entry(
    scan_id: str,
    seq: int,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = OriginalDep,
) -> dict[str, Any]:
    """One ledger entry with the payload sent and the original code it was built from."""
    row = get_scan_row(session, scan_id)
    results = scan_payloads(state, row, "open a payload")
    detail = results.ledger_entry_detail(seq, finding_map(session, scan_id))
    candidate = (detail or {}).get("entry", {}).get("candidate_id")
    audit.record(state.db, actor=principal.username, action="privacy.read_original",
                 resource=f"{scan_id}#{seq}", client=client_of(request),
                 outcome="allowed" if detail else "not_found",
                 detail={"candidate_id": candidate})  # fmt: skip
    if detail is None:
        raise not_found("ledger entry")
    return detail


@router.get("/scans/{scan_id}/ledger/{seq}/preview")
def scan_ledger_preview(
    scan_id: str,
    seq: int,
    level: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = OriginalDep,
) -> dict[str, Any]:
    """The same finding's payload as another scan of the project prepared it at ``level``.

    Nothing is prepared or sent here: the payload is read from the ledger of a completed scan of
    the same project at that level, matched by the candidate's fingerprint. 404 when no such scan
    covered the finding, so the page can say which scan to run. A scan sealed with another
    passphrase than this one is passed over: one request carries one passphrase.
    """
    if level not in {"L1", "L2", "L3", "L4"}:
        raise ApiError(400, "invalid_level", "level must be L1, L2, L3 or L4")
    row = get_scan_row(session, scan_id)
    fingerprint = scan_payloads(state, row, "open a payload").fingerprint_of(seq)
    if fingerprint is None:
        raise not_found("ledger entry")
    others = session.scalars(
        select(ScanRow)
        .where(
            ScanRow.project_id == row.project_id,
            ScanRow.status == "completed",
            ScanRow.privacy_level == level,
            ScanRow.id != row.id,
        )
        .order_by(ScanRow.finished_at.desc())
    ).all()
    refused: ApiError | None = None
    for other in others:
        try:
            results = scan_payloads(state, other, "open a payload")
        except ApiError as error:
            refused = refused or error
            continue
        other_seq = results.seq_of_fingerprint(fingerprint)
        if other_seq is None:
            continue
        detail = results.ledger_entry_detail(other_seq, finding_map(session, other.id))
        if detail is None:
            continue
        audit.record(state.db, actor=principal.username, action="privacy.read_original",
                     resource=f"{other.id}#{other_seq}", client=client_of(request),
                     outcome="allowed", detail={"preview_for": f"{scan_id}#{seq}"})  # fmt: skip
        return {**detail, "source_scan_id": other.id, "source_seq": other_seq}
    message = f"no completed scan of this project at {level} prepared this finding"
    if refused is not None:
        if not locked(_scan_settings(state, row, _completed(row)[0])):
            raise refused  # this scan opens without a passphrase, so asking for the other's helps
        message += "; one that is sealed with another passphrase was not searched"
    raise ApiError(404, "no_scan_at_level", message)


def terms_file_for(state: ServerState, session: Session, row: ScanRow) -> Path | None:
    """The listed-terms file the scan's zero-leak check uses (as the scan job chooses it)."""
    project = session.get(Project, row.project_id)
    if project is not None and project.source_type == "sample" and state.config.sample_dir:
        candidate = state.config.sample_dir / "ground-truth" / "terms.txt"
        return candidate if candidate.is_file() else None
    if row.workspace:
        candidate = ScanPaths(Path(row.workspace)).source / ".codekavach-terms.txt"
        return candidate if candidate.is_file() else None
    return None


def verification(
    state: ServerState, session: Session, row: ScanRow, expect_head: str | None = None
) -> dict[str, Any]:
    """The full ledger verification of a scan: chain, payload hashes, listed terms.

    ``expect_head`` is an entry hash the reader kept, for example from a report. The last entry
    the database recorded when the scan finished is compared in any case.
    """
    results = scan_payloads(state, row, "verify the stored payloads")
    steps = results.verify(terms_file_for(state, session, row), expect_head)
    recorded = (row.privacy or {}).get("ledger_head")
    chain = results.chain(recorded)
    if (
        chain.ok is not False
        and expect_head is not None
        and all(record.entry_hash != expect_head for record in results.reader.records(None))
    ):
        chain = ChainCheck(False, chain.entries, EXPECTED_ENTRY_MISSING)
    held = {step.name: step.ok for step in steps}
    if chain.ok is False or held.get("payloads") is False:
        notices.record(session, row, notices.LEDGER_BROKEN)
    data = {step.name: step.data if isinstance(step.data, dict) else {} for step in steps}
    records = results.records()
    sent = [record for record in records if str(record.outcome.value) == "sent"]
    payloads = data.get("payloads", {})
    terms = data.get("terms", {})
    return {
        "scan_id": row.id,
        # null: the ledger holds no entry, so nothing was verified
        # a listed term that was found is a figure of its own and breaks no record
        "ok": chain.ok if all(step.ok for step in steps if step.name != "terms") else False,
        "chain_ok": chain.ok,
        "chain_status": chain.status,
        "chain_reason": chain.detail,
        "entries": chain.entries,
        "reason": chain.reason,
        "chain_guarantee": chain.guarantee,
        "chain_seal": chain.seal,
        "recorded_head": recorded,
        "expected_head": expect_head,
        "payloads_orphaned": len(results.reader.orphaned_payloads()),
        "first_bad_seq": (data.get("chain") or {}).get("first_bad_seq"),
        "hashes_ok": int(payloads.get("checked", 0)) - len(payloads.get("mismatched", [])),
        "hashes_mismatched": len(payloads.get("mismatched", [])),
        "payloads_missing": len(payloads.get("missing", [])),
        "payloads_unreadable": len(payloads.get("unreadable", [])),
        "blocked": sum(1 for record in records if str(record.outcome.value) == "blocked"),
        # Payloads are stored by hash, so two identical payloads are one file and one check.
        "payloads_sent": len(sent),
        "payloads_distinct": len({record.payload_hash for record in sent}),
        "terms_checked": int(terms.get("checked", 0)),
        "terms_found": len(terms.get("hits", [])),
        "head_hash": records[-1].entry_hash if records else None,
        "message": "; ".join(str(step.summary or step.message) for step in steps),
        "steps": [
            {
                "name": step.name,
                "ok": step.ok,
                "summary": step.summary or step.message,
                "warnings": [text for _code, text in step.warnings],
            }
            for step in steps
        ],
        "verified_at": utcnow(),
    }


def _verdict(result: dict[str, Any]) -> str:
    """The one-word result of the text report; an empty ledger is not a pass."""
    if result["ok"] is None:
        return "NOT CHECKED (the ledger holds no entry)"
    return "PASS" if result["ok"] else "FAIL"


def _chain_sentence(result: dict[str, Any]) -> str:
    if result["chain_ok"] is None:
        return "Chain: nothing to verify, the ledger holds no entry"
    state = "intact" if result["chain_ok"] else f"broken ({result['chain_reason']})"
    return f"Chain: {state} over {result['entries']} entries; head {result['head_hash'] or '-'}"


def _expected_head(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    head = value.strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", head) is None:
        raise ApiError(422, "expect_head_invalid", "an entry hash has 64 hexadecimal characters")
    return head


@router.post("/scans/{scan_id}/ledger/verify")
def verify_ledger(
    scan_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    expect_head: Annotated[
        str | None,
        Query(description="An entry hash you kept (a report prints one) that must still exist."),
    ] = None,
    principal: Any = LedgerDep,
) -> dict[str, Any]:
    """Walk the hash chain, re-hash every stored payload and search for the listed terms now."""
    row = get_scan_row(session, scan_id)
    result = verification(state, session, row, _expected_head(expect_head))
    audit.record(state.db, actor=principal.username, action="privacy.verify_ledger",
                 resource=scan_id, client=client_of(request))  # fmt: skip
    return result


@router.get("/scans/{scan_id}/ledger-verification")
def verification_report(
    scan_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    format: str = "json",  # noqa: A002 - the documented query parameter
    principal: Any = LedgerDep,
) -> Response:
    """Download the verification report (``json`` or ``txt``)."""
    row = get_scan_row(session, scan_id)
    result = verification(state, session, row)
    audit.record(state.db, actor=principal.username, action="privacy.verification_report",
                 resource=scan_id, client=client_of(request))  # fmt: skip
    if format == "txt":
        lines = [
            f"CodeKavach egress ledger verification for scan {scan_label(scan_id) or scan_id}"
            + (f" ({scan_id})" if scan_label(scan_id) else ""),
            f"Verified at {result['verified_at'].isoformat()}",
            f"Result: {_verdict(result)}",
            _chain_sentence(result),
            *([f"Guarantee: {result['chain_guarantee']}"] if result["chain_guarantee"] else []),
            f"Payload hashes: {result['hashes_ok']} match, {result['hashes_mismatched']} "
            f"mismatch, {result['payloads_missing']} missing, {result['payloads_unreadable']} "
            f"not readable without the ledger's key ({result['payloads_sent']} payloads "
            f"sent, {result['payloads_distinct']} distinct; identical payloads are stored and "
            "checked once)",
            f"Blocked by the egress guard: {result['blocked']}",
            f"Listed terms: {result['terms_checked']} checked, {result['terms_found']} found "
            "(verbatim search only)",
            "",
            *[f"[{'ok' if step['ok'] else 'FAIL'}] {step['summary']}" for step in result["steps"]],
            *[f"[warning] {text}" for step in result["steps"] for text in step["warnings"]],
        ]
        media, body, suffix = "text/plain; charset=utf-8", "\n".join(lines) + "\n", "txt"
    elif format == "json":
        media = "application/json"
        body = json.dumps(result, default=str, indent=2, sort_keys=True) + "\n"
        suffix = "json"
    else:
        raise ApiError(400, "invalid_format", "format is json or txt")
    return Response(
        body,
        media_type=media,
        headers={"Content-Disposition":
                 f'attachment; filename="ledger-verification-{scan_id}.{suffix}"'},
    )  # fmt: skip


@router.get("/scans/{scan_id}/privacy/attestation.{fmt}")
def download_attestation(
    scan_id: str,
    fmt: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = ReportDep,
) -> Response:
    """The structured privacy attestation as JSON, or the PDF report that carries it."""
    row = get_scan_row(session, scan_id)
    paths, core_id = _completed(row)
    if fmt == "pdf":
        return download_report(scan_id, "pdf", request, state, session, False, principal)
    if fmt != "json":
        raise ApiError(404, "format_unavailable", "the attestation is available as json or pdf")
    from codekavach.core.models.enums import PrivacyLevel  # noqa: PLC0415
    from codekavach.privacy.attestation import (  # noqa: PLC0415
        ATTESTATION_SCHEMA,
        UnknownScanError,
        build_attestation,
    )

    results = scan_payloads(state, row, "build the attestation")
    settings = results.settings
    terms = terms_file_for(state, session, row)
    if terms is not None:
        privacy = settings.privacy.model_copy(update={"domain_terms_file": terms})
        settings = settings.model_copy(update={"privacy": privacy})
    try:
        attestation = build_attestation(
            paths.state_dir, core_id, settings, level=PrivacyLevel(row.privacy_level)
        )
    except UnknownScanError:
        raise ApiError(409, "scan_records_missing",
                       "the stored records of this scan are gone, so it cannot be attested",
                       ) from None  # fmt: skip
    except Exception as error:  # noqa: BLE001 - reported as an API error, not a 500
        raise ApiError(503, "attestation_failed", "the attestation could not be built",
                       hint=type(error).__name__) from None  # fmt: skip
    records = results.records()
    levels: dict[str, int] = {}
    for record in records:
        if record.ref_seq is not None:
            continue  # a response record, not another request at that level
        levels[str(record.level.value)] = levels.get(str(record.level.value), 0) + 1
    privacy_extras(state, row)
    stored = row.privacy or {}
    body: dict[str, Any] = {
        "schema": ATTESTATION_SCHEMA,
        "attestation": attestation.to_api(),
        "scan_id": scan_id,
        "scan_reference": scan_label(scan_id),
        "core_scan_id": core_id,
        "levels_used": levels,
        "bytes_sent": stored.get("bytes_sent"),
        "lines_sent": stored.get("lines_sent"),
        "ledger_head_hash": records[-1].entry_hash if records else None,
        "generated_at": utcnow(),
        "digest": attestation.digest(),
        "digest_algorithm": "sha256 over the canonical JSON of the attestation member",
    }
    from codekavach.report.signature import SigningKeyError  # noqa: PLC0415

    try:
        body = state.report_signer(settings).sign(json.loads(json.dumps(body, default=str)))
    except SigningKeyError as error:
        raise ApiError(503, "signing_key_unusable", str(error)) from None
    audit.record(state.db, actor=principal.username, action="privacy.attestation",
                 resource=scan_id, client=client_of(request))  # fmt: skip
    return Response(
        json.dumps(body, indent=2, sort_keys=True) + "\n",
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="attestation-{scan_id}.json"'},
    )


@router.get("/report-signing-key", dependencies=[ReportDep])
def report_signing_key(state: StateDep) -> dict[str, str]:
    """The public key of the signatures on integrity manifests and attestations.

    Hand it to a client by another route than the report itself.
    """
    from codekavach.report.signature import ALGORITHM, SigningKeyError  # noqa: PLC0415
    from codekavach.server.routers.platform import server_settings  # noqa: PLC0415

    try:
        signer = state.report_signer(server_settings(state))
    except SigningKeyError as error:
        raise ApiError(503, "signing_key_unusable", str(error)) from None
    return {"algorithm": ALGORITHM, "key_id": signer.key_id, "public_key": signer.public_pem()}


@router.get("/scans/{scan_id}/reports", dependencies=[ReportDep])
def list_reports(
    scan_id: str,
    state: StateDep,
    session: SessionDep,
    audience: Audience = Audience.TECHNICAL,
) -> dict[str, Any]:
    """The report formats that can be downloaded for this scan, and the integrity manifest."""
    row = get_scan_row(session, scan_id)
    formats = [fmt for fmt in audience.formats(available_formats()) if fmt not in ALIASES]
    reports = audience.folder(ScanPaths(Path(row.workspace)).reports) if row.workspace else None
    query = "" if audience is Audience.TECHNICAL else f"?audience={audience.value}"

    def entry(fmt: str, path: Path | None) -> dict[str, Any]:
        done = path is not None and path.is_file()
        digest = None
        if done and path is not None and fmt == "manifest":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return {
            "format": fmt,
            "label": LABELS.get(fmt, fmt.upper()),
            "media_type": MEDIA_TYPES.get(fmt, "application/octet-stream"),
            "available": True,
            "reason": None,
            "rendered": done,
            "size": path.stat().st_size if done and path is not None else None,
            "sha256": digest,
            "url": f"/api/v1/scans/{scan_id}/reports/{fmt}{query}",
        }

    items = [entry(fmt, report_file(reports, fmt) if reports else None) for fmt in formats]
    if formats:
        items.append(entry("manifest", reports / MANIFEST if reports else None))
    return {
        "scan_id": scan_id,
        "audience": audience.value,
        "ready": row.status == "completed",
        "sections": audience.sections(scan_results(state, row).settings)
        if row.status == "completed"
        else [],
        "formats": items,
    }


@router.get(
    "/scans/{scan_id}/reports/{fmt}",
    response_class=FileResponse,
    response_model=None,
    responses={202: {"description": "The report is being rendered; ask again."}},
)
def download_report(
    scan_id: str,
    fmt: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    inline: bool = False,
    audience: Audience = Audience.TECHNICAL,
    principal: Any = ReportDep,
) -> Response:
    """Download the report in ``fmt``, rendered first when missing or older than the triage.

    ``audience`` chooses the sections of a document (HTML, PDF, Word, Markdown): ``executive`` has
    the summary, the roadmap and the attestation, ``compliance`` the scope, the method and the
    annex, ``technical`` everything. Each lists every finding.

    A report that is not ready within the wait (20 seconds, or ``Prefer: wait=<seconds>``) answers
    202 with ``Retry-After`` and its progress. Rendering goes on; the same request sent again waits
    for it and then downloads it.
    """
    row = get_scan_row(session, scan_id)
    target = _report_target(state, session, row, fmt, _wait_seconds(request), audience,
                            principal.user_id)  # fmt: skip
    if isinstance(target, ReportTask):
        return _still_rendering(scan_id, target)
    return _report_response(request, state, session, row, principal, fmt, target, inline, audience)


REPORT_WAIT_SECONDS: Final = 20.0
"""How long a request waits for a report before it answers with the progress instead."""
RETRY_SECONDS: Final = 2


def _wait_seconds(request: Request) -> float:
    """The wait a client prefers (RFC 7240 ``respond-async`` or ``wait``), at most the default."""
    for item in ",".join(request.headers.getlist("prefer")).lower().split(","):
        name, _, value = item.partition(";")[0].partition("=")
        if name.strip() == "respond-async":
            return 0.0
        if name.strip() == "wait" and (seconds := value.strip().strip('"')).isdecimal():
            return min(float(seconds), REPORT_WAIT_SECONDS)
    return REPORT_WAIT_SECONDS


def _still_rendering(scan_id: str, task: ReportTask) -> JSONResponse:
    return JSONResponse(
        {"scan_id": scan_id, **task.progress()},
        status_code=202,
        headers={"Retry-After": str(RETRY_SECONDS)},
    )


@dataclass(frozen=True)
class _ReportSource:
    """What the reports of a scan are rendered from, read before the render is queued."""

    paths: ScanPaths
    core_id: str
    statuses: dict[str, str]
    settings: Any
    zero_leak: Any
    project_name: str | None
    changed: datetime | None
    finished: datetime | None
    folder: Path

    def file(self, fmt: str) -> Path:
        return report_file(self.folder, fmt)

    def fresh(self, fmt: str) -> bool:
        return is_fresh(self.file(fmt), self.changed)

    def findings(self) -> list[Any]:
        return apply_statuses(read_findings(self.paths, self.core_id), self.statuses)

    def render(self, fmt: str, findings: list[Any]) -> Path:
        return render(
            fmt,
            scan_json=self.paths.scan_json,
            state_dir=self.paths.state_dir,
            findings=findings,
            settings=self.settings,
            out_dir=self.folder,
            zero_leak=self.zero_leak,
            stem="report",
            project_name=self.project_name,
            changed_at=self.changed or self.finished,
        )


def _report_source(
    state: ServerState,
    session: Session,
    row: ScanRow,
    audience: Audience = Audience.TECHNICAL,
) -> _ReportSource:
    paths, core_id = _completed(row)
    # The time of the last change is read first: a change made after that leaves the report stale.
    changed = state.reports_changed_at(as_utc(row.triage_updated_at), row.tenant_id)
    return _ReportSource(
        paths=paths,
        core_id=core_id,
        statuses={
            item.id: item.status
            for item in session.scalars(select(FindingRow).where(FindingRow.scan_id == row.id))
        },
        settings=audience.settings(
            state.report_settings(scan_results(state, row).settings, row.tenant_id)
        ),
        zero_leak=(row.privacy or {}).get("zero_leak"),
        project_name=_project_name(session, row),
        changed=changed,
        finished=as_utc(row.finished_at),
        folder=audience.folder(paths.reports),
    )


def _report_target(
    state: ServerState,
    session: Session,
    row: ScanRow,
    fmt: str,
    seconds: float,
    audience: Audience,
    owner: str,
) -> Path | ReportTask:
    """The file of the report in ``fmt``, or the task that renders it after ``seconds``."""
    _completed(row)
    formats = available_formats()
    if fmt not in formats and not (fmt == "manifest" and formats):
        raise ApiError(404, "format_unavailable", f"no renderer for the format {fmt}")
    formats = audience.formats(formats)
    if fmt not in formats and fmt != "manifest":
        raise ApiError(400, "format_without_audience",
                       f"the {fmt} export is the same for every audience")  # fmt: skip
    source = _report_source(state, session, row, audience)
    target = source.folder / MANIFEST if fmt == "manifest" else source.file(fmt)

    def ready() -> bool:
        return _manifest_current(state, source, formats) if fmt == "manifest" else source.fresh(fmt)

    def work(task: ReportTask) -> Path:
        if fmt == "manifest":
            return _render_manifest(state, source, formats, task)
        with state.reports.writing(target):
            if source.fresh(fmt):  # rendered for a manifest while this one was queued
                return target
            return source.render(fmt, source.findings())

    deadline = time.monotonic() + seconds
    for _ in range(2):  # a render under way may have started before the latest triage
        if ready():
            break
        try:
            task = state.reports.start(target, fmt, work, owner)
        except TooManyRendersError:
            raise ApiError(
                429,
                "too_many_reports",
                "you have too many reports being rendered; wait for one to finish",
                headers={"Retry-After": str(RETRY_SECONDS)},
            ) from None
        if not state.reports.wait(target, task, max(0.0, deadline - time.monotonic())):
            return task
        if task.error is not None:
            what = "the integrity manifest could not be written"
            if fmt != "manifest":
                what = f"the {fmt} report could not be rendered"
            raise ApiError(503, "report_failed", what, hint=task.error)
    return target


LINK_SECONDS: Final = 300


@router.post(
    "/scans/{scan_id}/reports/{fmt}/link",
    response_model=dict[str, Any],
    responses={202: {"description": "The report is being rendered; ask again."}},
)
def report_link(
    scan_id: str,
    fmt: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    audience: Audience = Audience.TECHNICAL,
    inline: bool = False,
    principal: Any = ReportDep,
) -> dict[str, Any] | JSONResponse:
    """A download link for the report that works once, without a token, for five minutes.

    The link is signed (HMAC-SHA256 over the tenant, the artefact and the expiry) with a key kept
    in the server's data directory; the report's path and SHA-256 are recorded as an artefact. A
    report that is still being rendered answers 202, as its download does. With ``inline`` the link
    shows the report in a frame of the dashboard instead of saving it.
    """
    row = get_scan_row(session, scan_id)
    target = _report_target(state, session, row, fmt, _wait_seconds(request), audience,
                            principal.user_id)  # fmt: skip
    if isinstance(target, ReportTask):
        return _still_rendering(scan_id, target)
    artefact = ReportArtefact(
        id=new_id("art"),
        tenant_id=row.tenant_id,
        scan_id=row.id,
        format=fmt,
        path=str(target),
        sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
        size=target.stat().st_size,
    )
    session.add(artefact)
    session.flush()
    expires = int(time.time()) + LINK_SECONDS
    signature = sign_link(state, artefact.id, tenant_of(row), expires)
    audit.record(state.db, actor=principal.username, action="report.link",
                 resource=artefact.id, client=client_of(request),
                 tenant_id=row.tenant_id)  # fmt: skip
    return {
        "artefact_id": artefact.id,
        "sha256": artefact.sha256,
        "expires_at": expires,
        "url": f"/api/v1/reports/{artefact.id}/download?exp={expires}&sig={signature}"
        + ("&inline=true" if inline else ""),
    }


def sign_link(state: ServerState, artefact_id: str, tenant: str, expires: int) -> str:
    """The HMAC-SHA256 of a download link (hex)."""
    key = bytes.fromhex(state.config.secret_file("download.key"))
    message = f"{tenant}|{artefact_id}|{expires}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


_used_links: set[str] = set()
_used_lock = threading.Lock()


@router.get("/reports/{artefact_id}/download")
def download_by_link(
    artefact_id: str,
    exp: int,
    sig: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    inline: bool = False,
) -> FileResponse:
    """Download through a signed link: once, before it expires, unchanged since it was signed.

    Every refusal is a 404 (never saying why) and is audited.
    """
    artefact = session.get(ReportArtefact, artefact_id)
    row = session.get(ScanRow, artefact.scan_id) if artefact is not None else None
    reason = None
    if artefact is None or row is None:
        reason = "unknown"
    elif exp < time.time():
        reason = "expired"
    elif not hmac.compare_digest(sig, sign_link(state, artefact.id, tenant_of(row), exp)):
        reason = "bad_signature"
    else:
        with _used_lock:
            if sig in _used_links:
                reason = "used"
            else:
                _used_links.add(sig)
    target = Path(artefact.path) if artefact is not None else None
    if (
        reason is None
        and target is not None
        and artefact is not None
        and (
            not target.is_file()
            or hashlib.sha256(target.read_bytes()).hexdigest() != artefact.sha256
        )
    ):
        reason = "changed"
    if reason is not None or target is None or artefact is None or row is None:
        audit.record(state.db, actor="link", action="report.link_download", resource=artefact_id,
                     outcome="denied", client=client_of(request),
                     detail={"reason": reason or "unknown"})  # fmt: skip
        raise not_found("report")
    audit.record(state.db, actor="link", action="report.link_download", resource=artefact.id,
                 client=client_of(request), tenant_id=row.tenant_id)  # fmt: skip
    kind = f"-{target.parent.name}" if target.parent.name in set(Audience) else ""
    return FileResponse(
        target,
        media_type=MEDIA_TYPES.get(artefact.format, "application/octet-stream"),
        filename=f"codekavach-{row.id}{kind}.{target.name.split('.', 1)[-1]}",
        content_disposition_type="inline" if inline else "attachment",
        headers=SHOWN_IN_THE_DASHBOARD if inline else None,
    )


MANIFEST: Final = "report.manifest.json"


def _project_name(session: Session, row: ScanRow) -> str | None:
    project = session.get(Project, row.project_id)
    return project.name if project else None


def _render_manifest(
    state: ServerState, source: _ReportSource, formats: list[str], task: ReportTask
) -> Path:
    """Render every missing or stale format, then hash them all into ``report.manifest.json``."""
    names = [fmt for fmt in formats if fmt not in ALIASES]
    findings = source.findings()
    files: list[Path] = []
    for done, fmt in enumerate(names):
        task.step(fmt, done, len(names) + 1)
        target = source.file(fmt)
        with state.reports.writing(target):
            if not source.fresh(fmt):
                try:
                    source.render(fmt, findings)
                except Exception as error:  # noqa: BLE001 - it is left out of the manifest
                    _log.warning(
                        "manifest_format_skipped", format=fmt, error_type=type(error).__name__
                    )
                    continue
        files.append(target)
    task.step("manifest", len(names), len(names) + 1)
    return render_manifest(
        scan_json=source.paths.scan_json,
        state_dir=source.paths.state_dir,
        findings=findings,
        settings=source.settings,
        out_dir=source.folder,
        files=files,
        project_name=source.project_name,
        changed_at=source.changed or source.finished,
        signer=state.report_signer(source.settings),
    )


def _manifest_current(state: ServerState, source: _ReportSource, formats: list[str]) -> bool:
    """Whether the signed manifest lists exactly the fresh reports, each with its present bytes.

    The manifest is then served as it is, so an auditor's earlier download keeps matching its hash.
    One from an earlier release, or signed with a key no longer in use, is written again.
    """
    from codekavach.report.signature import SigningKeyError, check  # noqa: PLC0415

    manifest = source.folder / MANIFEST
    if not is_fresh(manifest, source.changed):
        return False
    try:
        document = json.loads(manifest.read_text("utf-8"))
        listed = {item["file"]: item["sha256"] for item in document["files"]}
        signer = state.report_signer(source.settings)
    except (OSError, ValueError, KeyError, TypeError, SigningKeyError):
        return False
    if check(document, signer.public_bytes).state != "confirmed":
        return False
    present = {source.file(fmt) for fmt in formats if source.fresh(fmt)}
    return listed.keys() == {path.name for path in present} and all(
        hashlib.sha256(path.read_bytes()).hexdigest() == listed[path.name] for path in present
    )


def _report_response(
    request: Request,
    state: ServerState,
    session: Session,
    row: ScanRow,
    principal: Any,
    fmt: str,
    target: Path,
    inline: bool,
    audience: Audience,
) -> FileResponse:
    scan_id = row.id
    audit.record(state.db, actor=principal.username, action="report.download",
                 resource=f"{scan_id}.{fmt}", client=client_of(request))  # fmt: skip
    project = session.get(Project, row.project_id)
    base = re.sub(r"[^A-Za-z0-9]+", "-", project.name if project else "project").strip("-")
    # "report.compliance.html" keeps its "compliance.html" so it never shares a name with the HTML.
    suffix = target.name.split(".", 1)[1] if target.name.startswith("report.") else target.name
    kind = "" if audience is Audience.TECHNICAL else f"-{audience.value}"
    filename = f"codekavach-{base.lower() or 'project'}-{scan_id}{kind}.{suffix}"
    response = FileResponse(
        target,
        media_type=MEDIA_TYPES.get(fmt, "application/octet-stream"),
        filename=filename,
        content_disposition_type="inline" if inline else "attachment",
    )
    if inline:
        response.headers.update(SHOWN_IN_THE_DASHBOARD)
    return response


SHOWN_IN_THE_DASHBOARD: Final = {
    # A report shows text of the scanned code. Displayed on the dashboard's own origin it gets an
    # origin of its own (sandbox), runs no script and loads nothing.
    "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; "
    "img-src data:; font-src data:; frame-ancestors 'self'",
    "X-Frame-Options": "SAMEORIGIN",
}


@router.get("/scans/{scan_id}/delta")
def download_delta(
    scan_id: str,
    baseline: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = ReportDep,
) -> FileResponse:
    """The retest delta of this scan against an earlier scan of the same project, as HTML."""
    row = get_scan_row(session, scan_id)
    base_row = get_scan_row(session, baseline)
    if base_row.id == row.id or base_row.project_id != row.project_id:
        raise ApiError(422, "baseline_invalid",
                       "the baseline must be another scan of the same project")  # fmt: skip
    if row.is_diff or base_row.is_diff:
        raise ApiError(409, "scan_partial", "a retest delta compares two full scans; a diff scan "
                       "covers only some of the files")  # fmt: skip
    paths, core_id = _completed(row)
    base_paths, base_core = _completed(base_row)

    def findings_of(item: ScanRow, item_paths: ScanPaths, item_core: str) -> list[Any]:
        statuses = {
            f.id: f.status
            for f in session.scalars(select(FindingRow).where(FindingRow.scan_id == item.id))
        }
        return apply_statuses(read_findings(item_paths, item_core), statuses)

    results = scan_results(state, row)
    target = paths.reports / f"delta-{base_row.id}.html"
    try:
        render_delta(
            current=(paths.scan_json, paths.state_dir, findings_of(row, paths, core_id)),
            baseline=(base_paths.scan_json, base_paths.state_dir,
                      findings_of(base_row, base_paths, base_core)),
            settings=state.report_settings(results.settings, row.tenant_id),
            out=target,
            project_name=_project_name(session, row),
        )  # fmt: skip
    except Exception as error:  # noqa: BLE001 - reported as an API error, not a 500
        raise ApiError(503, "report_failed", "the delta report could not be rendered",
                       hint=type(error).__name__) from None  # fmt: skip
    audit.record(state.db, actor=principal.username, action="report.download",
                 resource=f"{scan_id}.delta", client=client_of(request),
                 detail={"baseline": base_row.id})  # fmt: skip
    project = session.get(Project, row.project_id)
    base = re.sub(r"[^A-Za-z0-9]+", "-", project.name if project else "project").strip("-")
    return FileResponse(
        target,
        media_type="text/html; charset=utf-8",
        filename=f"codekavach-{base.lower() or 'project'}-{scan_id}.delta-{base_row.id}.html",
    )


@router.post("/scans/{scan_id}/sync/github")
def sync_github(
    scan_id: str,
    body: GithubSyncBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = SyncDep,
) -> dict[str, Any]:
    """Plan (dry run) or perform the GitHub issue sync of the scan's open findings."""
    from codekavach.server.github import sync_scan  # noqa: PLC0415

    row = get_scan_row(session, scan_id)
    paths, _ = _completed(row)
    query = select(FindingRow).where(FindingRow.scan_id == scan_id)
    if body.finding_ids:
        query = query.where(FindingRow.id.in_(body.finding_ids))
    findings = list(session.scalars(query.order_by(FindingRow.severity_rank.desc())))
    if body.finding_ids and len(findings) != len(set(body.finding_ids)):
        raise ApiError(404, "finding_not_in_scan", "a finding id does not belong to this scan")
    if body.token_ref and principal.tenant_id != DEFAULT_TENANT:
        # The references name secrets of the server, which belong to its operator.
        raise ApiError(
            403,
            "operator_required",
            "the server's GitHub token is used for the default organisation only",
            "preview with a dry run and no token, or run codekavach sync github yourself",
        )
    result = sync_scan(
        findings,
        repo=body.repo,
        token_ref=body.token_ref,
        dry_run=body.dry_run,
        allowed_refs=state.config.github_token_refs,
        complete=not body.finding_ids and every_stage_worked(paths),
    )
    audit.record(state.db, actor=principal.username, action="sync.github", resource=scan_id,
                 client=client_of(request),
                 detail={"repo": body.repo, "dry_run": body.dry_run,
                         "findings": len(findings),
                         "created": result.get("created", 0)})  # fmt: skip
    return result
