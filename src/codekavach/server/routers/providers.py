"""Routes ``/providers``: definitions of an operator, checks of an organisation, the selection.

Owning epic: E32.

``/providers/definitions`` changes the server for every organisation and needs a server operator
(ADR-0031). Checks run with the organisation's own key and are its own rows.
"""

from typing import Any

from fastapi import APIRouter, Depends, Request

from codekavach.config import ConfigError
from codekavach.server import audit, provider_checks, provider_definitions
from codekavach.server.auth.dependencies import (
    Principal,
    SessionDep,
    StateDep,
    client_of,
    require,
)
from codekavach.server.errors import ApiError, not_found
from codekavach.server.provider_keys import described, load_server_settings, opened
from codekavach.server.providers import selection
from codekavach.server.rbac import Permission
from codekavach.server.schemas import NewProviderBody, ProviderDefinitionBody, ProviderTestBody
from codekavach.server.state import ServerState

router = APIRouter(tags=["system"])
ReadDep = Depends(require(Permission.read))
OperatorDep = Depends(require(Permission.settings_write))
TestDep = Depends(require(Permission.provider_test))
LedgerDep = Depends(require(Permission.ledger_read))


def _invalid(error: ConfigError) -> ApiError:
    return ApiError(500, "config_invalid", f"the configuration is invalid: {type(error).__name__}")


@router.get("/providers/selection")
def provider_selection(state: StateDep, principal: Principal = ReadDep) -> dict[str, Any]:
    """Which provider a scan of the caller's organisation uses, and why not the others."""
    default = state.get_settings().get("default_provider")
    try:
        with opened(state, principal.tenant_id, state.provider_overrides()) as live:
            return selection(load_server_settings(state, live), str(default) if default else None)
    except ConfigError as error:
        raise _invalid(error) from None


@router.get("/providers/checks")
def provider_check_list(
    state: StateDep, session: SessionDep, principal: Principal = ReadDep
) -> list[dict[str, Any]]:
    """The last health check and the last conformance run of each provider."""
    try:
        settings = load_server_settings(state, described(state, principal.tenant_id))
    except ConfigError as error:
        raise _invalid(error) from None
    return provider_checks.latest(session, principal.tenant_id, list(settings.llm.providers))


@router.get("/providers/checks/{check_id}/ledger")
def provider_check_ledger(
    check_id: str, state: StateDep, session: SessionDep, principal: Principal = LedgerDep
) -> list[dict[str, Any]]:
    """The egress ledger entries of one check, with the synthetic text that was sent."""
    found = provider_checks.ledger_entries(state, session, principal.tenant_id, check_id)
    if found is None:
        raise not_found("provider check")
    return found


@router.post("/providers/{provider_id}/conformance")
def provider_conformance(
    provider_id: str,
    request: Request,
    state: StateDep,
    body: ProviderTestBody | None = None,
    principal: Principal = TestDep,
) -> dict[str, Any]:
    """Measure whether a provider behaves as a scan needs it to; at most four small requests."""
    found = provider_checks.check_conformance(
        state, tenant_id=principal.tenant_id, provider_id=provider_id,
        model=body.model if body is not None else None, actor=principal.username,
    )  # fmt: skip
    if found is None:
        raise not_found("provider")
    audit.record(state.db, actor=principal.username, action="provider.conformance",
                 resource=provider_id, client=client_of(request), tenant_id=principal.tenant_id,
                 outcome="allowed" if found["ok"] else "failed")  # fmt: skip
    return found


@router.get("/providers/definitions", dependencies=[OperatorDep])
def provider_definition_list(state: StateDep) -> list[dict[str, Any]]:
    """The providers that were added on the dashboard, as their form shows them."""
    return provider_definitions.described(state)


@router.get("/providers/definitions/options", dependencies=[OperatorDep])
def provider_definition_options(state: StateDep) -> dict[str, Any]:
    """The services, protocols, hosts and key references a definition may name."""
    try:
        return provider_definitions.options(state)
    except ConfigError as error:
        raise _invalid(error) from None


def _save(
    state: ServerState,
    provider_id: str,
    body: ProviderDefinitionBody,
    principal: Principal,
    client: str,
    create: bool,
) -> dict[str, Any]:
    action = "provider.create" if create else "provider.update"
    try:
        dropped = provider_definitions.save(
            state, provider_id, body, by=principal.username, create=create
        )
    except ApiError as error:
        audit.record(state.db, actor=principal.username, action=action, resource=provider_id[:64],
                     outcome="denied", client=client, detail={"reason": error.code})  # fmt: skip
        raise
    audit.record(state.db, actor=principal.username, action=action, resource=provider_id,
                 client=client, detail={"keys_deleted": dropped})  # fmt: skip
    saved = next(i for i in provider_definitions.described(state) if i["id"] == provider_id)
    return {**saved, "keys_deleted": dropped}


@router.post("/providers/definitions", status_code=201)
def create_provider(
    body: NewProviderBody, request: Request, state: StateDep, principal: Principal = OperatorDep
) -> dict[str, Any]:
    """Add a provider for every organisation (a server operator)."""
    fields = ProviderDefinitionBody.model_validate(body.model_dump(exclude={"id"}))
    return _save(state, body.id, fields, principal, client_of(request), create=True)


@router.put("/providers/definitions/{provider_id}")
def update_provider(
    provider_id: str,
    body: ProviderDefinitionBody,
    request: Request,
    state: StateDep,
    principal: Principal = OperatorDep,
) -> dict[str, Any]:
    """Replace a definition. A new address deletes the keys that were saved for the old one."""
    return _save(state, provider_id, body, principal, client_of(request), create=False)


@router.delete("/providers/definitions/{provider_id}")
def delete_provider(
    provider_id: str, request: Request, state: StateDep, principal: Principal = OperatorDep
) -> dict[str, Any]:
    """Delete a definition and the keys that organisations saved for it."""
    dropped = provider_definitions.delete(state, provider_id)
    audit.record(state.db, actor=principal.username, action="provider.delete",
                 resource=provider_id, client=client_of(request),
                 detail={"keys_deleted": dropped})  # fmt: skip
    return {"ok": True, "keys_deleted": dropped}
