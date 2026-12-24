"""Routes ``/projects/{id}/protected``: code and values that are never sent, wherever they are.

Owning epic: E32.

The dashboard's side of ``codekavach privacy protect``. Code is registered by its path in the
newest completed scan of the project, values by a list. The values of a request are reduced to
keyed hashes at once; they are not stored, logged or put in the audit log, and an answer never
repeats them. Reading needs ``privacy:read_ledger``, changing ``privacy:protect``.
"""

from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.server import audit, protected
from codekavach.server.auth.dependencies import SessionDep, StateDep, client_of, require
from codekavach.server.db.models import Project, ScanRow
from codekavach.server.db.tenancy import visible
from codekavach.server.errors import ApiError, not_found
from codekavach.server.insights import whole_project
from codekavach.server.rbac import Permission
from codekavach.server.results import ScanPaths
from codekavach.server.routers.platform import server_settings
from codekavach.server.schemas import ProtectCodeBody, ProtectValuesBody
from codekavach.server.state import ServerState

if TYPE_CHECKING:
    from codekavach.privacy.protect.match import Protection
    from codekavach.privacy.protect.register import Registered

router = APIRouter(tags=["privacy"])
LedgerDep = Depends(require(Permission.ledger_read))
ProtectDep = Depends(require(Permission.protect))


def _project(session: Session, project_id: str, *, change: bool = False) -> Project:
    """The project; with ``change`` its row is locked until the request ends."""
    query = select(Project).where(Project.id == project_id)
    project = session.scalars(query.with_for_update() if change else query).first()
    if project is None or not visible(session, project):
        raise not_found("project")
    return project


def _read(session: Session, state: ServerState, project: Project) -> "Protection":
    from codekavach.privacy.protect.errors import ProtectError  # noqa: PLC0415

    try:
        return protected.read(session, state, project)
    except ProtectError as error:
        raise ApiError(
            409, "protected_content_unreadable",
            f"{error}; until it is removed or restored, scans of this project send nothing",
            hint="restore the database, or remove every registration and register again",
        ) from None  # fmt: skip


def latest_paths(session: Session, project_id: str) -> ScanPaths | None:
    """The workspace of the newest completed scan of the whole project that is still kept."""
    query = whole_project(
        select(ScanRow).where(ScanRow.project_id == project_id, ScanRow.status == "completed")
    ).order_by(ScanRow.finished_at.desc())
    for scan in session.scalars(query):
        if scan.workspace and visible(session, scan):
            paths = ScanPaths(Path(scan.workspace))
            if paths.source.is_dir():
                return paths
    return None


def files_of(state: ServerState, paths: ScanPaths) -> Any:
    """The files of a scan's copy of the code, parsed when they are asked for."""
    from codekavach.ingest.discovery import discover  # noqa: PLC0415
    from codekavach.parsing.stage import LazyAst  # noqa: PLC0415

    settings = server_settings(state)
    files = discover(paths.source, settings, own_output=(paths.state_dir,))
    return LazyAst(paths.source, {file.path: file for file in files}, settings.parsing)


def protected_files(session: Session, state: ServerState, project: Project) -> Any:
    """The verdict per file of the newest scan, or ``None`` when no code is registered."""
    protection = _read(session, state, project)
    paths = latest_paths(session, project.id)
    if paths is None or not any(entry.kind == "code" for entry in protection.store.entries):
        return None
    return protection.code_matcher(files_of(state, paths))


def _registered(made: "Registered") -> dict[str, Any]:
    return {
        **made.entry.summary(),
        "common": made.common,
        "not_compared": list(made.not_compared),
    }


@router.get("/projects/{project_id}/protected", dependencies=[LedgerDep])
def list_protected(project_id: str, state: StateDep, session: SessionDep) -> dict[str, Any]:
    """What is registered: labels, actions and counts, never content."""
    protection = _read(session, state, _project(session, project_id))
    return {
        "entries": [entry.summary() for entry in protection.store.entries],
        "source_available": latest_paths(session, project_id) is not None,
    }


@router.get("/projects/{project_id}/protected/check", dependencies=[LedgerDep])
def check_protected(project_id: str, state: StateDep, session: SessionDep) -> dict[str, Any]:
    """Which files of the newest scan hold registered code, and so are kept back."""
    protection = _read(session, state, _project(session, project_id))
    paths = latest_paths(session, project_id)
    if paths is None:
        raise ApiError(409, "no_scan", "no completed scan of the project is kept; scan it first")
    return {
        "registered": len(protection.store.entries),
        "values": len(protection.store.values),
        "matches": protection.matches(files_of(state, paths)),
    }


@router.post("/projects/{project_id}/protected/code", status_code=201)
def protect_code(
    project_id: str,
    body: ProtectCodeBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = ProtectDep,
) -> dict[str, Any]:
    """Protect a file or directory of the project and every copy of its functions."""
    from codekavach.privacy.protect.errors import RegistrationError  # noqa: PLC0415
    from codekavach.privacy.protect.register import register_code  # noqa: PLC0415
    from codekavach.privacy.protect.store import ProtectAction  # noqa: PLC0415

    path = PurePosixPath(body.path)
    if path.is_absolute() or ".." in path.parts:
        raise ApiError(400, "invalid_path", "give a path relative to the project root")
    project = _project(session, project_id, change=True)
    protection = _read(session, state, project)
    paths = latest_paths(session, project_id)
    if paths is None:
        raise ApiError(409, "no_scan", "code is registered from a completed scan of the project; "
                       "scan it first (level L0 sends nothing)")  # fmt: skip
    try:
        made = register_code(
            paths.source,
            Path(path),
            settings=server_settings(state),
            key=protection.key,
            label=body.label,
            action=ProtectAction(body.action),
            own_output=(paths.state_dir,),
        )
    except RegistrationError as error:
        raise ApiError(400, "not_registered", str(error)) from None
    protected.write(project, protection, protection.store.adding(made.entry))
    audit.record(state.db, actor=principal.username, action="project.protect",
                 resource=project_id, client=client_of(request),
                 detail={"entry": made.entry.id, "kind": "code", "action": body.action,
                         "functions": len(made.entry.code)})  # fmt: skip
    return _registered(made)


@router.post("/projects/{project_id}/protected/values", status_code=201)
def protect_values(
    project_id: str,
    body: ProtectValuesBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = ProtectDep,
) -> dict[str, Any]:
    """Block every request that holds one of the values; only keyed hashes are kept."""
    from codekavach.privacy.protect.errors import RegistrationError  # noqa: PLC0415
    from codekavach.privacy.protect.register import register_values, value_lines  # noqa: PLC0415

    project = _project(session, project_id, change=True)
    protection = _read(session, state, project)
    try:
        lines = value_lines(body.values.get_secret_value())
        made = register_values(lines, key=protection.key, label=body.label)
    except RegistrationError as error:
        raise ApiError(400, "not_registered", str(error)) from None
    protected.write(project, protection, protection.store.adding(made.entry))
    audit.record(state.db, actor=principal.username, action="project.protect",
                 resource=project_id, client=client_of(request),
                 detail={"entry": made.entry.id, "kind": "values",
                         "values": len(made.entry.values)})  # fmt: skip
    return _registered(made)


@router.delete("/projects/{project_id}/protected/{entry_id}")
def remove_protected(
    project_id: str,
    entry_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = ProtectDep,
) -> dict[str, Any]:
    """End one registration. The next scan may send that content."""
    project = _project(session, project_id, change=True)
    protection = _read(session, state, project)
    try:
        protected.write(project, protection, protection.store.without(entry_id))
    except KeyError:
        raise not_found("registration") from None
    audit.record(state.db, actor=principal.username, action="project.unprotect",
                 resource=project_id, client=client_of(request),
                 detail={"entry": entry_id})  # fmt: skip
    return {"ok": True, "removed": entry_id}


@router.delete("/projects/{project_id}/protected")
def remove_all_protected(
    project_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = ProtectDep,
) -> dict[str, Any]:
    """End every registration, also when they can no longer be read."""
    project = _project(session, project_id, change=True)
    project.protected_content = None
    audit.record(state.db, actor=principal.username, action="project.unprotect",
                 resource=project_id, client=client_of(request),
                 detail={"entry": "all"})  # fmt: skip
    return {"ok": True, "removed": "all"}
