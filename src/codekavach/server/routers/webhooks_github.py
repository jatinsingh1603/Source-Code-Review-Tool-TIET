"""Route ``/webhooks/github``: what GitHub sends to the App.

Owning epic: E32.

The route is public, so the signature is all that stands before it. It is checked over the bytes
as they came, before anything of them is read. A refusal says nothing about why, and the audit log
counts repeated ones instead of listing them (``server.audit``). The answer to an accepted delivery
comes before the work (202), which is done by ``server.github_app``.
"""

from typing import Annotated, Any, Final

from fastapi import APIRouter, Header, Request
from starlette.concurrency import run_in_threadpool

from codekavach.server import audit
from codekavach.server.auth.dependencies import StateDep, client_of
from codekavach.server.errors import ApiError, not_found
from codekavach.server.github_app import GitHubApp
from codekavach.server.state import ServerState

router = APIRouter(tags=["webhooks"])
MAX_NAME: Final = 100


def _refused(state: ServerState, client: str) -> None:
    audit.record(state.db, actor="anonymous", action="github.webhook", outcome="denied",
                 client=client, detail={"reason": "signature"})  # fmt: skip


@router.post("/webhooks/github", status_code=202)
async def github_webhook(
    request: Request,
    state: StateDep,
    x_github_event: Annotated[str, Header()] = "",
    x_github_delivery: Annotated[str, Header()] = "",
    x_hub_signature_256: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Accept a signed delivery of the GitHub App; 404 while no App is configured."""
    app: GitHubApp | None = getattr(request.app.state, "github_app", None)
    if app is None:
        raise not_found("endpoint")
    body = await request.body()  # ``middleware.BodyLimit`` counts it as it comes
    if not await run_in_threadpool(app.signed, body, x_hub_signature_256):
        await run_in_threadpool(_refused, state, client_of(request))
        raise ApiError(401, "webhook_refused", "refused")
    if not 0 < len(x_github_delivery) <= MAX_NAME or len(x_github_event) > MAX_NAME:
        raise ApiError(400, "webhook_invalid", "the delivery cannot be read")
    try:
        status = await run_in_threadpool(app.accept, x_github_event, x_github_delivery, body)
    except ValueError:
        raise ApiError(400, "webhook_invalid", "the delivery cannot be read") from None
    return {"ok": True, "status": status}
