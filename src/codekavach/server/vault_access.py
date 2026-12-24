"""Who holds the key of an organisation's mapping vaults, and how a scan gets at it.

Owning epic: E32. Governed by ADR-0018.

Every scan has a mapping vault and an egress ledger of its own, sealed with one key. An
organisation's ``vault_key_custody`` decides where that key comes from:

- ``operator``: the server's vault passphrase, or, with ``vault_key_ref``, a passphrase the
  operator keeps for this organisation alone;
- ``tenant_passphrase``: a passphrase the organisation keeps to itself. It comes with the request
  that starts the scan, stays in the memory of the process that runs it until the scan ends, and
  has to come again with each request that opens the scan's payloads or reviews a finding. The
  server stores nothing that opens the vault;
- ``external_kms``: the organisation's own key (``vault_key_id``) in the key-management service the
  operator configured, opened with the credential ``vault_key_ref`` names.

What a scan used is written to its ``settings.json`` (references only), so a later change of
custody affects new scans and never locks or unlocks an old one. Nothing falls back to the
server's passphrase: a scan whose key is known to be missing is not started, and one that finds out
later (a key-management service that refuses) prepares and sends nothing.

The passphrase travels in the ``X-CodeKavach-Vault-Passphrase`` header, as base64 of its UTF-8
bytes, so any character may be used and it is in no URL, body, database row or log line.
``PassphraseHeader`` holds it for the length of the request under a ``memory:`` reference
(``config.keys.held_secret``). A rotation takes the passphrase to change to in a second header,
``X-CodeKavach-New-Vault-Passphrase``, handled the same way.
"""

import base64
import binascii
import importlib
from collections.abc import Mapping
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from codekavach.config.keys import UNSET_SECRET, held_secret, resolve_secret, secret_status
from codekavach.server.db.models import Tenant
from codekavach.server.errors import ApiError
from codekavach.server.key_refs import KeyRefNotAllowedError, check_vault_key_ref

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.server.config import ServerConfig

HEADER: Final = "X-CodeKavach-Vault-Passphrase"
NEW_HEADER: Final = "X-CodeKavach-New-Vault-Passphrase"
MIN_PASSPHRASE: Final = 12
MAX_PASSPHRASE: Final = 1024
OPERATOR: Final = "operator"
TENANT_PASSPHRASE: Final = "tenant_passphrase"  # noqa: S105 - a custody name
EXTERNAL_KMS: Final = "external_kms"

_given: ContextVar[str | None] = ContextVar("codekavach_vault_passphrase", default=None)
_new: ContextVar[str | None] = ContextVar("codekavach_new_vault_passphrase", default=None)


class CustodyError(ValueError):
    """A key custody that cannot work as asked; the message says what is missing."""


# --- the request header ---------------------------------------------------------------------


def _decode(raw: str) -> str | None:
    """The passphrase in the header, or ``None`` when the header is not base64 of UTF-8 text."""
    try:
        text = base64.b64decode(raw.strip(), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    return text if 0 < len(text) <= MAX_PASSPHRASE else None


class PassphraseHeader:
    """Holds the passphrase in one header of a request in memory until the response is sent."""

    def __init__(self, app: ASGIApp, *, new: bool = False) -> None:
        self.app = app
        self._header, self._held = (NEW_HEADER, _new) if new else (HEADER, _given)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Hand the request on with the passphrase at hand, or refuse a malformed header."""
        raw = Headers(scope=scope).get(self._header) if scope["type"] == "http" else None
        if raw is None:
            await self.app(scope, receive, send)
            return
        passphrase = _decode(raw)
        if passphrase is None:
            message = f"{self._header} must be the base64 form of the passphrase"
            code = "vault_passphrase_invalid"
            refusal = JSONResponse(
                {"ok": False, "error": {"code": code, "message": message}, "detail": message,
                 "request_id": scope.get("state", {}).get("request_id")},
                status_code=400,
            )  # fmt: skip
            await refusal(scope, receive, send)
            return
        with held_secret(passphrase) as reference:
            token = self._held.set(reference)
            try:
                await self.app(scope, receive, send)
            finally:
                self._held.reset(token)


# --- choosing a custody ----------------------------------------------------------------------


def check_custody(
    settings: "Settings",
    config: "ServerConfig",
    *,
    custody: str,
    vault_key_ref: str | None,
    vault_key_id: str | None,
) -> None:
    """Refuse a custody this server cannot honour, before anything is stored.

    Raises:
        KeyRefNotAllowedError: the operator did not list the reference.
        ValueError: the parts do not belong together, or the server lacks what they need.
    """
    if vault_key_ref is not None:
        if custody == TENANT_PASSPHRASE:
            raise CustodyError(
                "an organisation that keeps its own passphrase has no vault_key_ref: the server "
                "must not be able to find the passphrase"
            )
        check_vault_key_ref(vault_key_ref, config)
    if vault_key_id is not None and custody != EXTERNAL_KMS:
        raise CustodyError("vault_key_id belongs to the custody external_kms only")
    if custody == TENANT_PASSPHRASE and config.job_mode == "queue":
        raise CustodyError(
            "this server runs scans in separate workers, so a passphrase could reach them only "
            "through storage; tenant_passphrase needs CODEKAVACH_SERVER_JOB_MODE left unset"
        )
    if custody == EXTERNAL_KMS:
        if vault_key_ref is None or vault_key_id is None:
            raise CustodyError(
                "external_kms needs vault_key_ref (the credential) and vault_key_id (the key)"
            )
        kms = settings.privacy.vault.kms
        host = (urlsplit(kms.endpoint).hostname or "") if kms.endpoint else ""
        if not host or host.lower() not in {item.lower() for item in kms.host_allowlist}:
            raise CustodyError(
                "this server has no key-management service: the operator sets "
                "CODEKAVACH_PRIVACY__VAULT__KMS__ENDPOINT and lists its host in "
                "CODEKAVACH_PRIVACY__VAULT__KMS__HOST_ALLOWLIST"
            )


# --- running a scan ---------------------------------------------------------------------------


def _with_vault(overrides: Mapping[str, Any], vault: Mapping[str, Any]) -> dict[str, Any]:
    privacy = dict(overrides.get("privacy") or {})
    current = dict(privacy.get("vault") or {})
    return {**overrides, "privacy": {**privacy, "vault": {**current, **vault}}}


def described(
    overrides: Mapping[str, Any], tenant: Tenant | None, config: "ServerConfig"
) -> dict[str, Any]:
    """``overrides`` with the key source of ``tenant``; references only, so safe to store.

    Raises:
        KeyRefNotAllowedError: the operator took the organisation's reference off the list.
    """
    if tenant is None:
        return dict(overrides)
    custody, reference = tenant.vault_key_custody, tenant.vault_key_ref
    if custody == TENANT_PASSPHRASE:
        return _with_vault(overrides, {"key_source": "passphrase", "passphrase": UNSET_SECRET})
    if reference is not None:
        check_vault_key_ref(reference, config)
    if custody == EXTERNAL_KMS:
        kms = {"token": reference, "key_id": tenant.vault_key_id}
        return _with_vault(overrides, {"key_source": "kms", "kms": kms})
    if reference is not None:
        return _with_vault(overrides, {"key_source": "passphrase", "passphrase": reference})
    return dict(overrides)


def needs_passphrase(overrides: Mapping[str, Any]) -> bool:
    """Whether a scan with these stored overrides was sealed with a passphrase the server lacks."""
    vault = (overrides.get("privacy") or {}).get("vault") or {}
    return bool(vault.get("passphrase") == UNSET_SECRET)


def with_passphrase(overrides: Mapping[str, Any], reference: str) -> dict[str, Any]:
    """``overrides`` that resolve the passphrase through ``reference``; never to be stored."""
    return _with_vault(overrides, {"passphrase": reference})


def passphrase_to_start(tenant: Tenant | None, config: "ServerConfig") -> str | None:
    """The passphrase for a new scan of ``tenant``, or ``None`` when its custody needs none.

    Raises:
        ApiError: the custody cannot be honoured now; the scan is not created.
    """
    if tenant is None:
        return None
    if tenant.vault_key_custody != TENANT_PASSPHRASE:
        try:
            described({}, tenant, config)
        except KeyRefNotAllowedError as error:
            raise ApiError(409, "vault_key_unavailable", str(error)) from None
        if tenant.vault_key_custody == EXTERNAL_KMS and not (
            tenant.vault_key_ref and tenant.vault_key_id
        ):
            raise ApiError(409, "vault_key_unavailable", "this organisation's key-management key "
                           "is not set up: a server operator completes it",
                           hint="PUT /orgs/{id}/vault-key")  # fmt: skip
        # In queue mode the scan runs elsewhere, and only its worker can tell.
        if (
            tenant.vault_key_ref
            and config.job_mode != "queue"
            and secret_status(tenant.vault_key_ref).state != "set"
        ):
            raise ApiError(409, "vault_key_unavailable", "the key of this organisation's vaults is "
                           "not at hand on the server, so nothing could be reviewed: a server "
                           "operator restores what its vault_key_ref names")  # fmt: skip
        return None
    if config.job_mode == "queue":
        raise ApiError(409, "vault_key_unavailable", "this organisation keeps its own vault "
                       "passphrase, which a server with separate workers cannot pass to a scan "
                       "without storing it")  # fmt: skip
    reference = _given.get()
    if reference is None:
        raise passphrase_required("start a scan")
    return _strong(reference)


def _strong(reference: str) -> str:
    passphrase = resolve_secret(reference).get_secret_value()
    if len(passphrase) < MIN_PASSPHRASE:
        message = f"the vault passphrase needs at least {MIN_PASSPHRASE} characters"
        raise ApiError(400, "vault_passphrase_weak", message)
    return passphrase


def new_passphrase() -> str | None:
    """The passphrase this request asks to change to, or ``None``.

    Raises:
        ApiError: it is too short.
    """
    reference = _new.get()
    return None if reference is None else _strong(reference)


def key_origin(tenant: Tenant | None, server: str) -> str:
    """Where the vault key of an organisation's new scans comes from, in words; never a value."""
    if tenant is None:
        return server
    if tenant.vault_key_custody == TENANT_PASSPHRASE:
        return "passphrase (held by the organisation, given with each scan)"
    if tenant.vault_key_custody == EXTERNAL_KMS:
        return f"key-management service (key {tenant.vault_key_id})"
    return (
        "passphrase (kept by the operator for this organisation)"
        if tenant.vault_key_ref
        else server
    )


# --- opening a finished scan ------------------------------------------------------------------


def passphrase_required(purpose: str) -> ApiError:
    """The answer when a request came without the passphrase it needs."""
    return ApiError(
        409,
        "vault_passphrase_required",
        f"your organisation holds the vault passphrase; give it to {purpose}",
        hint=f"send it, base64-encoded, in the {HEADER} header",
    )


def locked(settings: "Settings") -> bool:
    """Whether these settings of a stored scan still lack the organisation's passphrase."""
    return settings.privacy.vault.passphrase == UNSET_SECRET


def _opens(state_dir: Path, settings: "Settings") -> bool:
    # By name, as in ``routers.admin``: the server may not import the module that defines a mapping
    # record (I3). The probe unseals the data key, reads no record and answers yes or no.
    vault_info = importlib.import_module("codekavach.privacy.vault.info").vault_info
    vault_error = importlib.import_module("codekavach.privacy.vault.errors").VaultError
    try:
        return vault_info(state_dir, settings=settings).key_available is True
    except vault_error:  # the scan kept no mapping, so there is nothing to open
        return True


def passphrase_wrong() -> ApiError:
    """The answer when the passphrase of a request is not the scan's."""
    message = "this is not the passphrase the scan was sealed with"
    return ApiError(409, "vault_passphrase_wrong", message)


def unlocked(settings: "Settings", state_dir: Path) -> "Settings | None":
    """``settings`` of a stored scan with the passphrase of this request, when it needs one.

    Without a passphrase they come back locked: metadata can be read, payloads cannot. ``None``
    means that the request has one, and that it is not the one the scan was sealed with.
    """
    reference = _given.get()
    if reference is None or not locked(settings):
        return settings
    vault = settings.privacy.vault.model_copy(update={"passphrase": reference})
    privacy = settings.privacy.model_copy(update={"vault": vault})
    opened = settings.model_copy(update={"privacy": privacy})
    return opened if _opens(state_dir, opened) else None


def passphrase_to_review(overrides: Mapping[str, Any]) -> dict[str, Any]:
    """The stored overrides of a scan, ready for another run over its vault in this request.

    Raises:
        ApiError: the scan needs its organisation's passphrase and the request has none.
    """
    if not needs_passphrase(overrides):
        return dict(overrides)
    reference = _given.get()
    if reference is None:
        raise passphrase_required("review a finding of this scan")
    return with_passphrase(overrides, reference)
