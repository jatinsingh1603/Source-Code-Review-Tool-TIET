"""Roles, permissions and the permission matrix of the REST API.

Owning epic: E32.

Every authenticated route declares one ``Permission`` through ``require``; the matrix below is the
only place that says which role holds it. ``auditor`` may read the original-versus-sent pairs of
the egress ledger (``privacy:read_original``); ``developer`` may run scans and triage findings but
not read originals; ``viewer`` reads results only. A developer proposes a decision about findings
and never approves one (``finding:approve``).

A role is held inside one organisation. ``SERVER_PERMISSIONS`` change the server itself, which every
organisation shares, so only a role held in the default organisation carries them: an administrator
of any other organisation administers that organisation, never the server (ADR-0014).
"""

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType


class Role(StrEnum):
    """The four server roles."""

    admin = "admin"
    auditor = "auditor"
    developer = "developer"
    viewer = "viewer"


class Permission(StrEnum):
    """What a route needs."""

    read = "read"
    project_write = "project:write"
    scan_run = "scan:run"
    finding_triage = "finding:triage"
    report_read = "report:read"
    ledger_read = "privacy:read_ledger"
    original_read = "privacy:read_original"
    provider_test = "provider:test"
    settings_write = "settings:write"
    users_admin = "users:admin"
    sync = "sync:github"
    audit_read = "audit:read"
    finding_review = "finding:review"  # send one finding to the model on demand
    finding_approve = "finding:approve"  # answer what another person proposed about findings
    protect = "privacy:protect"  # register content that is never sent, and end it


_ALL = frozenset(Permission)
_DEVELOPER = frozenset(
    {
        Permission.read,
        Permission.project_write,
        Permission.scan_run,
        Permission.finding_triage,
        Permission.report_read,
        Permission.ledger_read,
        Permission.provider_test,
        Permission.sync,
    }
)
_AUDITOR = _DEVELOPER | {
    Permission.original_read,
    Permission.audit_read,
    Permission.finding_review,
    Permission.finding_approve,
    Permission.protect,
}
_VIEWER = frozenset({Permission.read, Permission.report_read})

PERMISSIONS: Mapping[Role, frozenset[Permission]] = MappingProxyType(
    {
        Role.admin: _ALL,
        Role.auditor: frozenset(_AUDITOR),
        Role.developer: _DEVELOPER,
        Role.viewer: _VIEWER,
    }
)


SERVER_PERMISSIONS: frozenset[Permission] = frozenset({Permission.settings_write})
"""Server-wide: settings, policy, organisations, retention sweep, evaluation, server paths."""


def held(role: str, *, server_tenant: bool = True) -> frozenset[Permission]:
    """What ``role`` holds; without ``SERVER_PERMISSIONS`` outside the default organisation."""
    try:
        permissions = PERMISSIONS[Role(role)]
    except ValueError:
        return frozenset()
    return permissions if server_tenant else permissions - SERVER_PERMISSIONS


def permitted(role: str, permission: Permission, *, server_tenant: bool = True) -> bool:
    """Whether ``role`` holds ``permission`` (an unknown role holds nothing)."""
    return permission in held(role, server_tenant=server_tenant)
