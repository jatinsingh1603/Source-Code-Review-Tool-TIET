"""The tracker contract: what a forge or issue tracker implements for the finding sync.

Owning epic: E34.

GitHub is the delivered implementation (``integrations.github.issues.GitHubTracker``). GitLab,
Jira, Azure Boards and Bitbucket follow this interface without reshaping the core; the facts each
needs are recorded in ``docs/reference/integrations-github.md``. Every method takes and returns
plain values (the rendered ``IssueContent`` and a ``TrackerItem``), so a tracker never sees a
finding model and never decides what is written: rendering, thresholds and the secret guard stay
in the shared sync.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class TrackerCapabilities:
    """What a tracker supports; the sync degrades instead of failing when one is missing."""

    labels: bool = True
    board: bool = False
    sub_items: bool = False
    confidential_items: bool = False
    max_title: int = 240
    max_body: int = 65_536
    max_labels: int = 100


@dataclass(frozen=True)
class TrackerItem:
    """An item that exists in the tracker."""

    number: int
    key: str | None
    state: str  # open | closed
    content_hash: str | None = None
    url: str | None = None
    node_id: str | None = None
    item_id: int | None = None


@runtime_checkable
class TrackerAdapter(Protocol):
    """One forge or tracker."""

    id: str
    capabilities: TrackerCapabilities

    def find_by_marker(self, key: str) -> TrackerItem | None:
        """The item whose hidden marker carries ``key``, open or closed."""
        ...

    def create_item(self, title: str, body: str, labels: Sequence[str]) -> TrackerItem:
        """Create an item."""
        ...

    def update_item(self, item: TrackerItem, title: str, body: str, labels: Sequence[str]) -> None:
        """Replace an item's title, body and labels."""
        ...

    def close_item(self, item: TrackerItem, comment: str) -> None:
        """Comment, then close."""
        ...

    def reopen_item(self, item: TrackerItem, comment: str) -> None:
        """Reopen, then comment."""
        ...

    def ensure_labels(self, labels: Mapping[str, str]) -> None:
        """Create each missing label (name to colour); an existing one is left alone."""
        ...

    def board_sync(self, items: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
        """Place items on the tracker's board; returns counts and skipped reasons."""
        ...
