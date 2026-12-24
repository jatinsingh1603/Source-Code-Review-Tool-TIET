"""GitHub issue sync for server scans, through the E34 back end.

Owning epic: E32.

The server passes the scan's findings, with their triage status, to
``codekavach.integrations.github.sync.sync_findings``. The token is accepted only as a secret
reference (``env:``, ``file:``, ``keyring:``) so no credential travels in a request body or lands
in the database, and only a reference the server allows (``ServerConfig.github_token_refs``) so a
caller cannot make the server resolve, probe or send any other secret; without one the result is a
dry-run plan. When the back end is not installed the
route answers 501 ``backend_unavailable`` instead of an empty success.
"""

from collections.abc import Iterable, Sequence
from typing import Any, Final

from pydantic import SecretStr

from codekavach.core.log import get_logger
from codekavach.server.errors import ApiError

_log = get_logger("codekavach.server.github")
REFERENCE_PREFIXES: Final = ("env:", "file:", "keyring:")


def sync_scan(
    findings: Sequence[Any],
    *,
    repo: str,
    token_ref: str | None,
    dry_run: bool,
    allowed_refs: Sequence[str] = (),
    complete: bool = False,
) -> dict[str, Any]:
    """Plan or apply the issue sync of ``findings`` (``FindingRow`` objects).

    ``complete`` says that these are all findings of a scan whose stages all worked. Only then may
    an issue be closed because its finding is not among them.
    """
    if token_ref and not token_ref.startswith(REFERENCE_PREFIXES):
        raise ApiError(
            400,
            "token_not_reference",
            "pass the GitHub token as a reference such as env:GITHUB_TOKEN, never the token",
        )
    if token_ref and token_ref not in allowed_refs:
        raise ApiError(
            400,
            "token_ref_not_allowed",
            f"the token reference must be one of {', '.join(allowed_refs) or '(none)'}",
            hint="an admin sets the allowed references in the server configuration",
        )
    if not dry_run and not token_ref:
        raise ApiError(400, "token_required", "a token reference is needed to change issues")
    notes: list[str] = []
    if token_ref and not _reference_resolves(token_ref):
        if not dry_run:
            raise ApiError(
                400,
                "token_unresolved",
                f"the token reference {token_ref} is not set on the server",
                hint="set it in the server's environment, or preview with a dry run",
            )
        # A preview needs no token: plan as if the repository had no CodeKavach issues yet.
        notes.append(f"{token_ref} is not set on the server: existing issues were not read")
        token_ref = None
    try:
        from codekavach.integrations.github.sync import sync_findings  # noqa: PLC0415
    except ImportError:
        raise ApiError(
            501, "backend_unavailable", "the GitHub integration is not installed"
        ) from None
    items = []
    for row in findings:
        data = dict(row.data or {})
        data["status"] = row.status
        items.append(data)
    try:
        result = sync_findings(
            {"findings": items}, repo, token_ref, dry_run=dry_run, complete=complete
        )
    except ApiError:
        raise
    except Exception as error:  # noqa: BLE001 - reported as a gateway error, never a trace
        _log.warning("server_github_sync_failed", error_type=type(error).__name__)
        raise ApiError(
            502, "github_sync_failed", f"the GitHub sync failed: {type(error).__name__}"
        ) from None
    out: dict[str, Any] = dict(result)
    # sync_findings opens issues from medium up; say so, or the counts look short of the scan's.
    below = sum(1 for item in items if str(item.get("severity", "")).lower() in {"low", "info"})
    if below:
        notes.append(
            f"{below} low or informational finding{'s are' if below != 1 else ' is'} not synced: "
            "issues start at medium severity"
        )
    if notes:
        rest = [n for n in out.get("notes") or [] if not str(n).startswith("no token")]
        out["notes"] = [*notes, *rest]
    return out


def _reference_resolves(reference: str) -> bool:
    """Whether a secret reference has a value here; the value itself is not kept."""
    return resolved_reference((reference,)) is not None


def resolved_reference(references: Iterable[str]) -> SecretStr | None:
    """The secret of the first of ``references`` that has a value on this server."""
    from codekavach.config.errors import SecretResolutionError  # noqa: PLC0415
    from codekavach.config.keys import resolve_secret  # noqa: PLC0415

    for reference in references:
        try:
            secret = resolve_secret(reference)
        except SecretResolutionError:
            continue
        if secret.get_secret_value():
            return secret
    return None
