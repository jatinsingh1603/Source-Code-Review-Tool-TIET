"""Routes ``/projects``: create, list, read, update, delete, upload an archive, start a scan.

Owning epic: E32.

A project names a source: the bundled ``sample``, a local ``path`` on the server, an allow-listed
https ``git`` URL, a ``github`` repository read with the server's own GitHub token, or an
``upload``ed zip or tar archive. A git URL is checked when the project is
saved and again when it is cloned; an upload is checked as an archive (size, entry count,
compression ratio, traversal, links) before it is accepted, by a trial extraction into a scratch
directory that is removed afterwards.
"""

import base64
import os
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from fastapi import APIRouter, Depends, Request, Response, UploadFile
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from codekavach.server import audit
from codekavach.server.auth.dependencies import SessionDep, StateDep, client_of, require
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import Project, ProjectMember, ScanRow, utcnow
from codekavach.server.db.tenancy import visible, where_visible
from codekavach.server.errors import ApiError, not_found
from codekavach.server.github import resolved_reference
from codekavach.server.insights import whole_project
from codekavach.server.jobs.workspace import (
    ARCHIVE_SUFFIXES,
    ArchiveLimits,
    IntakeError,
    assert_safe_clone_url,
    assert_safe_git_ref,
    extract_archive,
)
from codekavach.server.rbac import Permission
from codekavach.server.routers.scans import scan_json, start_scan
from codekavach.server.schemas import ProjectCreate, ProjectUpdate, ScanCreate, SourceBody
from codekavach.server.state import ServerState, new_id

router = APIRouter(tags=["projects"])
ReadDep = Depends(require(Permission.read))
WriteDep = Depends(require(Permission.project_write))
RunDep = Depends(require(Permission.scan_run))
MAX_FILE_NAME: Final = 200  # what a file system and the column take, with room to spare
GITHUB_REPOSITORY: Final = re.compile(
    r"^(?:https://github\.com/)?(?P<name>[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}?)"
    r"(?:\.git)?/?$"
)


def project_json(session: Session, project: Project) -> dict[str, Any]:
    """The JSON of a project with its scan count and last scan."""
    scans = session.scalar(
        select(func.count()).select_from(ScanRow).where(ScanRow.project_id == project.id)
    )
    last = session.scalars(
        select(ScanRow)
        .where(ScanRow.project_id == project.id)
        .order_by(ScanRow.created_at.desc())
        .limit(1)
    ).first()
    # A diff scan read some of the files only: their number and languages are not the project's.
    whole = (
        last
        if last is None or not last.is_diff
        else session.scalars(
            whole_project(select(ScanRow).where(ScanRow.project_id == project.id))
            .order_by(ScanRow.created_at.desc())
            .limit(1)
        ).first()
    )
    return {
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "restricted": bool(project.restricted),
        "source": {
            "type": project.source_type,
            "path": project.source_path,
            "url": project.source_url,
            "ref": project.source_ref,
            "upload_name": project.upload_name,
        },
        "created_at": as_utc(project.created_at),
        "updated_at": as_utc(project.updated_at),
        "scans": scans or 0,
        "scan_count": scans or 0,
        "languages": (whole.languages or []) if whole is not None else [],
        "files": whole.files if whole is not None else 0,
        "last_scan": scan_json(last, project) if last is not None else None,
    }


def _check_path(state: ServerState, principal: Any, raw: str | None) -> None:
    """A local path names a directory on the server host: operators only, never the data dir."""
    if not state.config.allow_local_paths:
        raise ApiError(400, "path_source_disabled", "local path sources are disabled")
    if not principal.operator:
        raise ApiError(
            403,
            "forbidden",
            "only an admin of the default organisation may point a project at a directory on "
            "the server",
        )
    if not raw or not Path(raw).expanduser().is_dir():
        raise ApiError(400, "source_not_found", "the path is not a directory on the server")
    path = Path(raw).expanduser().resolve()
    data = state.config.data_dir.resolve()
    if path == data or path.is_relative_to(data) or data.is_relative_to(path):
        raise ApiError(400, "path_source_forbidden", "the path overlaps the server data directory")


def _check_source(state: ServerState, source: SourceBody, principal: Any) -> None:
    if source.type == "path":
        _check_path(state, principal, source.path)
    elif source.type == "git":
        try:
            if source.ref:
                assert_safe_git_ref(source.ref)
            assert_safe_clone_url(source.url or "", state.config.git_allowed_hosts)
        except IntakeError as error:
            raise ApiError(400, error.code, error.message) from None
    elif source.type == "github":
        _check_github(state, principal, source)
    elif source.type == "sample" and state.config.sample_dir is None:
        raise ApiError(400, "sample_missing", "the KavachBank sample is not installed")


def _check_github(state: ServerState, principal: Any, source: SourceBody) -> None:
    """A GitHub repository is read with the operator's token, so only an operator may name one."""
    if not principal.operator:
        raise ApiError(
            403,
            "forbidden",
            "only an admin of the default organisation may read a repository with the server's "
            "GitHub token",
        )
    if resolved_reference(state.config.github_token_refs) is None:
        raise ApiError(400, "github_token_missing", "the server has no GitHub token",
                       hint=f"set one of {', '.join(state.config.github_token_refs)}")  # fmt: skip
    found = GITHUB_REPOSITORY.match(source.url or "")
    if found is None or found["name"].endswith(("/.", "/..")):
        raise ApiError(400, "github_repository_invalid", "name the repository as owner/name")
    source.url = f"https://github.com/{found['name']}"
    try:
        if source.ref:
            assert_safe_git_ref(source.ref)
    except IntakeError as error:
        raise ApiError(400, error.code, error.message) from None


def _apply_source(project: Project, source: SourceBody) -> None:
    project.source_type = source.type
    project.source_path = (
        str(Path(source.path).expanduser().resolve()) if source.type == "path" and source.path
        else None
    )  # fmt: skip
    project.source_url = source.url if source.type in {"git", "github"} else None
    project.source_ref = source.ref if source.type in {"git", "github"} else None


@router.get("/intake")
def intake(state: StateDep, principal: Any = ReadDep) -> dict[str, Any]:
    """The sources a project of this caller may have, and the limits the server applies to them.

    ``reason`` says why a source is not available: ``disabled`` by the operator, ``operator_only``
    (it reads what belongs to the server), or ``not_configured``.
    """

    def source(reason: str | None, **more: Any) -> dict[str, Any]:
        return {"available": reason is None, "reason": reason, **more}

    config = state.config
    operator_only = None if principal.operator else "operator_only"
    has_git = shutil.which("git") is not None
    has_token = has_git and resolved_reference(config.github_token_refs) is not None
    return {
        "path": source(operator_only if config.allow_local_paths else "disabled"),
        "git": source(None if has_git else "not_configured", hosts=list(config.git_allowed_hosts)),
        "github": source(operator_only if has_token else "not_configured"),
        "upload": source(None, max_bytes=config.max_upload_bytes, suffixes=list(ARCHIVE_SUFFIXES)),
        "sample": source(None if config.sample_dir is not None else "not_configured"),
    }


@router.get("/projects", dependencies=[ReadDep])
def list_projects(
    session: SessionDep, response: Response, cursor: str | None = None, limit: int | None = None
) -> list[dict[str, Any]]:
    """Projects, newest first; with ``limit`` (and ``cursor``) one page at a time.

    A page's next cursor is in the ``X-Next-Cursor`` header (absent on the last page). The order
    is creation time then identifier, so a project created between two pages is never repeated.
    """
    order = (Project.created_at.desc(), Project.id.desc())
    query = where_visible(session, select(Project).order_by(*order), Project)
    if cursor:
        try:
            when, _, after_id = base64.urlsafe_b64decode(cursor.encode()).decode().partition("|")
            after = datetime.fromisoformat(when)
        except (ValueError, UnicodeDecodeError) as error:
            raise ApiError(400, "invalid_cursor", "the cursor is not valid") from error
        query = query.where(
            or_(
                Project.created_at < after,
                and_(Project.created_at == after, Project.id < after_id),
            )
        )
    if limit is not None or cursor:
        size = max(1, min(limit or 50, 200))
        rows = list(session.scalars(query.limit(size + 1)))
        if len(rows) > size:
            last = rows[size - 1]
            token = f"{last.created_at.isoformat()}|{last.id}".encode()
            response.headers["X-Next-Cursor"] = base64.urlsafe_b64encode(token).decode()
        return [project_json(session, project) for project in rows[:size]]
    return [project_json(session, project) for project in session.scalars(query)]


@router.post("/projects", status_code=201)
def create_project(
    body: ProjectCreate,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = WriteDep,
) -> dict[str, Any]:
    """Create a project."""
    _check_source(state, body.source, principal)
    project = Project(
        id=new_id("prj"),
        name=body.name,
        description=body.description or "",
        source_type=body.source.type,
        created_by=principal.user_id,
        tenant_id=principal.tenant_id,
        restricted=body.restricted,
    )
    _apply_source(project, body.source)
    session.add(project)
    session.flush()
    if body.restricted:  # whoever makes it goes on seeing it
        session.add(ProjectMember(project_id=project.id, user_id=principal.user_id))
        session.flush()
    audit.record(state.db, actor=principal.username, action="project.create",
                 resource=project.id, client=client_of(request),
                 detail={"source": body.source.type, "restricted": body.restricted})  # fmt: skip
    return project_json(session, project)


@router.get("/projects/{project_id}", dependencies=[ReadDep])
def get_project(project_id: str, session: SessionDep) -> dict[str, Any]:
    """One project."""
    project = session.get(Project, project_id)
    if project is None or not visible(session, project):
        raise not_found("project")
    return project_json(session, project)


@router.patch("/projects/{project_id}")
def update_project(
    project_id: str,
    body: ProjectUpdate,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = WriteDep,
) -> dict[str, Any]:
    """Rename, describe or re-point a project."""
    project = session.get(Project, project_id)
    if project is None or not visible(session, project):
        raise not_found("project")
    if body.name is not None:
        project.name = body.name
    if body.description is not None:
        project.description = body.description
    if body.source is not None:
        _check_source(state, body.source, principal)
        _apply_source(project, body.source)
    project.updated_at = utcnow()
    audit.record(state.db, actor=principal.username, action="project.update",
                 resource=project.id, client=client_of(request))  # fmt: skip
    return project_json(session, project)


@router.delete("/projects/{project_id}")
def delete_project(
    project_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = WriteDep,
) -> dict[str, Any]:
    """Delete a project, its scans and their workspaces."""
    project = session.get(Project, project_id)
    if project is None or not visible(session, project):
        raise not_found("project")
    scans = session.scalars(select(ScanRow).where(ScanRow.project_id == project_id)).all()
    for scan in scans:
        state.runner.cancel(scan.id)
        if scan.workspace:
            shutil.rmtree(scan.workspace, ignore_errors=True)
        state.hub.forget(scan.id)
        session.delete(scan)
    shutil.rmtree(state.config.uploads_dir / project_id, ignore_errors=True)
    session.delete(project)
    audit.record(state.db, actor=principal.username, action="project.delete",
                 resource=project_id, client=client_of(request))  # fmt: skip
    return {"ok": True, "deleted_scans": len(scans)}


@router.post("/projects/{project_id}/upload")
def upload_archive(
    project_id: str,
    file: UploadFile,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = WriteDep,
) -> dict[str, Any]:
    """Attach a zip or tar archive as the project's source (checked before it is kept)."""
    project = session.get(Project, project_id)
    if project is None or not visible(session, project):
        raise not_found("project")
    name = Path(file.filename or "upload.zip").name
    if not name.lower().endswith(ARCHIVE_SUFFIXES):
        raise ApiError(400, "archive_unsupported", "upload a .zip, .tar, .tar.gz or .tgz file")
    if len(os.fsencode(name)) > MAX_FILE_NAME:
        raise ApiError(400, "file_name_too_long", "the file name is longer than "
                       f"{MAX_FILE_NAME} bytes: give the archive a shorter one")  # fmt: skip
    target_dir = state.config.uploads_dir / project_id
    target_dir.mkdir(parents=True, exist_ok=True)
    staging = target_dir / f".incoming-{new_id('up')}"
    size = 0
    with staging.open("wb") as out:
        while chunk := file.file.read(1024 * 1024):
            size += len(chunk)
            if size > state.config.max_upload_bytes:
                out.close()
                staging.unlink(missing_ok=True)
                raise ApiError(413, "upload_too_large", "the archive exceeds the upload limit of "
                               f"{state.config.max_upload_bytes} bytes")  # fmt: skip
            out.write(chunk)
    limits = ArchiveLimits(
        max_entries=state.config.max_archive_entries,
        max_bytes=state.config.max_extracted_bytes,
        max_ratio=state.config.max_compression_ratio,
    )
    with tempfile.TemporaryDirectory(dir=state.config.data_dir) as scratch:
        try:
            root = extract_archive(staging, Path(scratch) / "check", limits)
            files = sum(1 for item in root.rglob("*") if item.is_file())
        except IntakeError as error:
            staging.unlink(missing_ok=True)
            audit.record(state.db, actor=principal.username, action="project.upload",
                         resource=project_id, outcome="rejected", client=client_of(request),
                         detail={"code": error.code})  # fmt: skip
            raise ApiError(400, error.code, error.message) from None
    final = target_dir / name
    staging.replace(final)
    for old in target_dir.iterdir():
        if old != final and old.is_file():
            old.unlink()
    project.source_type = "upload"
    project.upload_name = name
    project.source_path = project.source_url = project.source_ref = None
    project.updated_at = utcnow()
    audit.record(state.db, actor=principal.username, action="project.upload", resource=project_id,
                 client=client_of(request), detail={"bytes": size, "files": files})  # fmt: skip
    return {"ok": True, "file": name, "bytes": size, "files": files,
            "project": project_json(session, project)}  # fmt: skip


@router.post("/projects/{project_id}/scans", status_code=201)
def create_scan(
    project_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    body: ScanCreate | None = None,
    principal: Any = RunDep,
) -> dict[str, Any]:
    """Start a scan of the project."""
    project = session.get(Project, project_id)
    if project is None or not visible(session, project):
        raise not_found("project")
    return start_scan(state, session, project, body or ScanCreate(), principal,
                      client_of(request))  # fmt: skip
