"""Routes ``/projects/{id}/sarif``: the results of the client's own scanners (ADR-0027).

Owning epic: E32.
"""

from dataclasses import asdict
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, Request, UploadFile
from sqlalchemy.orm import Session

from codekavach.analysis.engines.adapters.external_sarif import MAX_EXTERNAL_BYTES
from codekavach.server import audit, sarif_imports
from codekavach.server.auth.dependencies import SessionDep, StateDep, client_of, require
from codekavach.server.db.models import Project
from codekavach.server.db.tenancy import visible
from codekavach.server.errors import ApiError, not_found
from codekavach.server.rbac import Permission

router = APIRouter(tags=["projects"])
ReadDep = Depends(require(Permission.read))
WriteDep = Depends(require(Permission.project_write))


def _project(session: Session, project_id: str) -> Project:
    project = session.get(Project, project_id)
    if project is None or not visible(session, project):
        raise not_found("project")
    return project


@router.get("/projects/{project_id}/sarif")
def list_sarif(
    project_id: str, state: StateDep, session: SessionDep, _principal: Any = ReadDep
) -> list[dict[str, Any]]:
    """The SARIF logs every scan of the project reads, one per tool."""
    project = _project(session, project_id)
    return [asdict(item) for item in sarif_imports.listed(state.config.uploads_dir, project.id)]


@router.post("/projects/{project_id}/sarif", status_code=201)
def upload_sarif(
    project_id: str,
    file: UploadFile,
    request: Request,
    state: StateDep,
    session: SessionDep,
    tool: Annotated[str | None, Form(max_length=64)] = None,
    principal: Any = WriteDep,
) -> dict[str, Any]:
    """Keep a SARIF log for the project's next scans, in place of the tool's earlier one."""
    project = _project(session, project_id)
    data = file.file.read(min(MAX_EXTERNAL_BYTES, state.config.max_upload_bytes) + 1)
    who, client = principal.username, client_of(request)
    try:
        if len(data) > state.config.max_upload_bytes:
            raise ApiError(413, "upload_too_large", "the file exceeds the upload limit of "
                           f"{state.config.max_upload_bytes} bytes")  # fmt: skip
        entry = sarif_imports.keep(state.config.uploads_dir, project.id, data, tool=tool, by=who)
    except ApiError as error:
        audit.record(state.db, actor=who, action="project.sarif_upload", resource=project.id,
                     outcome="rejected", client=client, detail={"code": error.code})  # fmt: skip
        raise
    audit.record(state.db, actor=who, action="project.sarif_upload", resource=project.id,
                 client=client, detail={"tool": entry.tool, "results": entry.results})  # fmt: skip
    return asdict(entry)


@router.delete("/projects/{project_id}/sarif/{tool}")
def delete_sarif(
    project_id: str,
    tool: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Any = WriteDep,
) -> dict[str, Any]:
    """Forget a tool's log: the next scan reports without it."""
    project = _project(session, project_id)
    if not sarif_imports.remove(state.config.uploads_dir, project.id, tool):
        raise not_found("SARIF log")
    audit.record(state.db, actor=principal.username, action="project.sarif_delete",
                 resource=project.id, client=client_of(request), detail={"tool": tool})  # fmt: skip
    return {"ok": True}
