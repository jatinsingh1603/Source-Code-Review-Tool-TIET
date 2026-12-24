"""Routes ``/projects/{id}/access`` and ``/projects/{id}/members``: who sees a restricted project.

Owning epic: E32.

A project is open to its whole organisation unless it is restricted. A restricted one is shown to
its members, to administrators and to auditors; to anyone else it does not exist (404). Being a
member gives no right of its own: what somebody may do in the project is what their role allows.
Administrators of the organisation decide both (ADR-0042).
"""

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.server import audit
from codekavach.server.auth.dependencies import (
    Principal,
    SessionDep,
    StateDep,
    client_of,
    require,
)
from codekavach.server.db.models import Membership, Project, ProjectMember, User
from codekavach.server.db.tenancy import tenant_of, visible
from codekavach.server.errors import not_found
from codekavach.server.rbac import Permission
from codekavach.server.schemas import ProjectAccessBody

router = APIRouter(tags=["projects"])
ReadDep = Depends(require(Permission.read))
AdminDep = Depends(require(Permission.users_admin))


def _project(session: Session, project_id: str) -> Project:
    project = session.get(Project, project_id)
    if project is None or not visible(session, project):
        raise not_found("project")
    return project


def _access(session: Session, project: Project) -> dict[str, Any]:
    """Whether the project is restricted, and its members with their role in the organisation."""
    rows = session.execute(
        select(User, Membership.role)
        .join(ProjectMember, ProjectMember.user_id == User.id)
        .join(Membership, Membership.user_id == User.id)
        .where(ProjectMember.project_id == project.id, Membership.tenant_id == tenant_of(project))
        .order_by(User.username)
    )
    return {
        "restricted": bool(project.restricted),
        "members": [
            {
                "id": user.id,
                "username": user.username,
                "display_name": user.full_name or user.username,
                "active": user.active,
                "role": role,
            }
            for user, role in rows
        ],
    }


@router.get("/projects/{project_id}/members", dependencies=[ReadDep])
def members(project_id: str, session: SessionDep) -> dict[str, Any]:
    """Whether the project is restricted, and who its members are."""
    return _access(session, _project(session, project_id))


@router.put("/projects/{project_id}/access")
def set_access(
    project_id: str,
    body: ProjectAccessBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Restrict the project to its members, or open it to the organisation (its administrator)."""
    project = _project(session, project_id)
    if bool(project.restricted) != body.restricted:
        project.restricted = body.restricted
        audit.record(state.db, actor=principal.username, action="project.access",
                     resource=project.id, client=client_of(request),
                     detail={"restricted": body.restricted})  # fmt: skip
    return _access(session, project)


@router.put("/projects/{project_id}/members/{user_id}")
def add_project_member(
    project_id: str,
    user_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Let a member of the organisation see the restricted project (its administrator)."""
    project = _project(session, project_id)
    if session.get(Membership, (principal.tenant_id, user_id)) is None:
        raise not_found("user")
    if session.get(ProjectMember, (project.id, user_id)) is None:
        session.add(ProjectMember(project_id=project.id, user_id=user_id))
        session.flush()
        audit.record(state.db, actor=principal.username, action="project.member_add",
                     resource=project.id, client=client_of(request),
                     detail={"user": user_id})  # fmt: skip
    return _access(session, project)


@router.delete("/projects/{project_id}/members/{user_id}")
def remove_project_member(
    project_id: str,
    user_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Take somebody off the restricted project (its administrator)."""
    project = _project(session, project_id)
    row = session.get(ProjectMember, (project.id, user_id))
    if row is None:
        raise not_found("member")
    session.delete(row)
    session.flush()
    audit.record(state.db, actor=principal.username, action="project.member_remove",
                 resource=project.id, client=client_of(request),
                 detail={"user": user_id})  # fmt: skip
    return _access(session, project)
