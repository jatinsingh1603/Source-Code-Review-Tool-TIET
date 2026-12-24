"""GitHub integration.

REST and GraphQL client, issue sync, Projects v2 sync, comments on pull requests, checks, SARIF
upload and App webhooks.

Owning epic: E34. Normative layout: docs/ARCHITECTURE.md section 3.

The entry points are loaded when they are first asked for: the conversation on a pull request, which
knows no host, reads the finding view of this package, so loading them here would make it depend on
which of the two is imported first.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from codekavach.integrations.github.pull_request import run_pull_request
    from codekavach.integrations.github.sync import run_github_sync, sync_findings

__all__ = ["run_github_sync", "run_pull_request", "sync_findings"]

_HOME: Final = {
    "run_github_sync": "sync",
    "run_pull_request": "pull_request",
    "sync_findings": "sync",
}


def __getattr__(name: str) -> Any:
    if name in _HOME:
        return getattr(import_module(f"{__name__}.{_HOME[name]}"), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
