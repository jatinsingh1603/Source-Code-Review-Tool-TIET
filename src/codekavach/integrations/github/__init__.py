"""GitHub integration.

REST and GraphQL client, issue sync, Projects v2 sync, comments on pull requests, checks, SARIF
upload and App webhooks.

Owning epic: E34. Normative layout: docs/ARCHITECTURE.md section 3.

The entry points are loaded when they are first asked for: the conversation on a pull request, which
knows no host, reads the finding view of this package, so loading them here would make it depend on
which of the two is imported first.
"""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from codekavach.integrations.github.pull_request import run_pull_request
    from codekavach.integrations.github.sync import run_github_sync, sync_findings

__all__ = ["run_github_sync", "run_pull_request", "sync_findings"]


def __getattr__(name: str) -> Any:
    if name == "run_pull_request":
        from codekavach.integrations.github.pull_request import run_pull_request  # noqa: PLC0415

        return run_pull_request
    if name == "run_github_sync":
        from codekavach.integrations.github.sync import run_github_sync  # noqa: PLC0415

        return run_github_sync
    if name == "sync_findings":
        from codekavach.integrations.github.sync import sync_findings  # noqa: PLC0415

        return sync_findings
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
