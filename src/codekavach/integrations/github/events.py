"""What the GitHub App does on an event.

Owning epic: E34.

``dispatch`` turns a delivery whose signature is verified into a ``Task``, or says why there is
nothing to do. It reads the few fields it needs through closed types and knows neither the server
nor GitHub. The payload names what to look at; what is scanned (the commit, its base, whether it
comes from a fork) is asked of GitHub again when the task runs.

``is_replay`` says whether a delivery came before. GitHub sends one again when it got no answer in
time, and whoever recorded one can. After an hour a person may want the same event to count again.
"""

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Annotated, Any, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

REPLAY_WINDOW: Final = timedelta(hours=1)
MAX_REPOSITORIES: Final = 1000

FullName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}$")
]
Commit = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Branch = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Kind = Literal["pull_request", "branch", "add", "remove", "remove_all", "schedule"]


class _Payload(BaseModel):
    """A part of a payload; what is not named is not read."""

    model_config = ConfigDict(frozen=True, extra="ignore", hide_input_in_errors=True)


class _Installation(_Payload):
    id: int


class _Repository(_Payload):
    full_name: FullName


class _HomeRepository(_Repository):
    default_branch: Branch


class _Event(_Payload):
    installation: _Installation


class _Head(_Payload):
    sha: Commit


class _Pull(_Payload):
    number: int = Field(ge=1)
    head: _Head


class PullRequestEvent(_Event):
    """``pull_request``."""

    action: str
    pull_request: _Pull
    repository: _Repository


class PushEvent(_Event):
    """``push``."""

    ref: str
    after: Commit
    deleted: bool = False
    repository: _HomeRepository


class _Suite(_Payload):
    head_sha: Commit
    head_branch: str | None = None
    pull_requests: tuple[_Pull, ...] = ()


class CheckSuiteEvent(_Event):
    """``check_suite``."""

    action: str
    check_suite: _Suite
    repository: _HomeRepository


class _Run(_Payload):
    check_suite: _Suite


class CheckRunEvent(_Event):
    """``check_run``."""

    action: str
    check_run: _Run
    repository: _HomeRepository


class InstallationEvent(_Event):
    """``installation``."""

    action: str
    repositories: tuple[_Repository, ...] = Field(default=(), max_length=MAX_REPOSITORIES)


class InstallationRepositoriesEvent(_Event):
    """``installation_repositories``."""

    action: str
    repositories_added: tuple[_Repository, ...] = Field(default=(), max_length=MAX_REPOSITORIES)
    repositories_removed: tuple[_Repository, ...] = Field(default=(), max_length=MAX_REPOSITORIES)


@dataclass(frozen=True)
class Task:
    """What to do. A scan has one repository; ``schedule`` comes from the server's own clock."""

    kind: Kind
    repositories: tuple[str, ...] = ()
    pull: int | None = None
    head_sha: str | None = None
    branch: str | None = None

    def as_payload(self) -> dict[str, Any]:
        """The task as the payload of a job."""
        return {**asdict(self), "repositories": list(self.repositories)}

    @classmethod
    def of_payload(cls, payload: Mapping[str, Any]) -> Self:
        """The task that ``as_payload`` wrote."""
        return cls(**{**payload, "repositories": tuple(payload["repositories"])})


@dataclass(frozen=True)
class Nothing:
    """There is nothing to do; ``reason`` is a code for the audit log."""

    reason: str


def _names(repositories: tuple[_Repository, ...]) -> tuple[str, ...]:
    return tuple(repository.full_name for repository in repositories)


def _pull_request(event: PullRequestEvent) -> Task | None:
    if event.action not in ("opened", "synchronize", "reopened"):
        return None
    pull = event.pull_request
    return Task(
        "pull_request", (event.repository.full_name,), pull=pull.number, head_sha=pull.head.sha
    )


def _push(event: PushEvent) -> Task | None:
    home = event.repository
    if event.deleted or event.ref != f"refs/heads/{home.default_branch}":
        return None
    return Task("branch", (home.full_name,), head_sha=event.after, branch=home.default_branch)


def _check_suite(event: CheckSuiteEvent) -> Task | None:
    return _rerun(event.action, event.check_suite, event.repository)


def _check_run(event: CheckRunEvent) -> Task | None:
    return _rerun(event.action, event.check_run.check_suite, event.repository)


def _rerun(action: str, suite: _Suite, repository: _HomeRepository) -> Task | None:
    """Somebody asked for the check again; a push of its own starts none here."""
    if action != "rerequested":
        return None
    names = (repository.full_name,)
    if suite.pull_requests:
        number = suite.pull_requests[0].number
        return Task("pull_request", names, pull=number, head_sha=suite.head_sha)
    if suite.head_branch == repository.default_branch:
        return Task("branch", names, head_sha=suite.head_sha, branch=suite.head_branch)
    return None


def _installation(event: InstallationEvent) -> Task | None:
    if event.action == "created":
        return Task("add", _names(event.repositories))
    return Task("remove_all") if event.action == "deleted" else None


def _repositories(event: InstallationRepositoriesEvent) -> Task | None:
    if event.action == "added":
        return Task("add", _names(event.repositories_added))
    return Task("remove", _names(event.repositories_removed)) if event.action == "removed" else None


# The model of each event and what it asks for; the two of an entry belong together.
EVENTS: Final[Mapping[str, tuple[type[_Event], Callable[[Any], Task | None]]]] = {
    "pull_request": (PullRequestEvent, _pull_request),
    "push": (PushEvent, _push),
    "check_suite": (CheckSuiteEvent, _check_suite),
    "check_run": (CheckRunEvent, _check_run),
    "installation": (InstallationEvent, _installation),
    "installation_repositories": (InstallationRepositoriesEvent, _repositories),
}


def dispatch(name: str, payload: Any, *, installation: int) -> Task | Nothing:
    """What the delivery ``payload`` of the event ``name`` asks for.

    Only events of ``installation`` do anything: whoever can install a public App would otherwise
    use this server for their own code.
    """
    if name not in EVENTS:
        return Nothing("ping" if name == "ping" else "event_not_handled")
    model, asked_by = EVENTS[name]
    try:
        event = model.model_validate(payload)
    except ValidationError:
        return Nothing("payload_not_understood")
    if event.installation.id != installation:
        return Nothing("other_installation")
    return asked_by(event) or Nothing("nothing_to_do")


def is_replay(accepted_at: datetime | None, now: datetime) -> bool:
    """Whether a delivery that was accepted at ``accepted_at`` (``None``: never) is a repetition."""
    return accepted_at is not None and now - accepted_at < REPLAY_WINDOW
