"""The tracker contract: what a forge or issue tracker implements for the finding sync.

Owning epic: E34.

``TrackerAdapter`` is for issues. ``ReviewHost`` is for the conversation on a pull or merge
request: ``integrations.conversation`` decides what is said, a host only says it.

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


@dataclass(frozen=True)
class ReviewThread:
    """A thread on a line of the change that this tool started.

    ``key`` is the fingerprint in the marker of its first comment. ``settled`` is true when the last
    word of the tool there was that the finding is gone; a thread that is ``resolved`` without it
    was resolved by a person.
    """

    key: str
    comment: str
    thread: str
    path: str
    body: str
    resolved: bool = False
    settled: bool = False


@dataclass(frozen=True)
class ReviewComment:
    """A new comment on the lines ``start`` to ``line`` of the changed file ``path``."""

    key: str
    path: str
    line: int
    body: str
    start: int | None = None


@runtime_checkable
class ReviewHost(Protocol):
    """The conversation on one pull or merge request."""

    def threads(self) -> Sequence[ReviewThread]:
        """The threads this tool started, never one that carries its marker under another author."""
        ...

    def lines(self, path: str) -> Mapping[int, str]:
        """The lines of the changed file that can carry a comment, by number, with their text."""
        ...

    def add(self, comments: Sequence[ReviewComment]) -> Sequence[ReviewComment]:
        """Post the comments and return those the host refused; one refusal loses no other."""
        ...

    def edit(self, thread: ReviewThread, body: str) -> None:
        """Replace the text of the first comment of a thread."""
        ...

    def reply(self, thread: ReviewThread, body: str) -> None:
        """Answer in a thread."""
        ...

    def resolve(self, thread: ReviewThread, resolved: bool) -> bool:
        """Resolve or reopen a thread; false when the token may not."""
        ...

    def summarise(self, body: str) -> str:
        """Write the one summary comment: ``created``, ``updated`` or ``unchanged``."""
        ...
