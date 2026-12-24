"""What the GitHub App does on each event."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from codekavach.integrations.github.events import Nothing, Task, dispatch, is_replay

pytestmark = pytest.mark.unit
SHA = "a" * 40
REPO = {"full_name": "o/r", "default_branch": "main"}


def event(**parts: Any) -> dict[str, Any]:
    return {"installation": {"id": 9}, "repository": REPO, **parts}


def pull(action: str) -> dict[str, Any]:
    return event(action=action, pull_request={"number": 7, "head": {"sha": SHA}})


def suite(**extra: Any) -> dict[str, Any]:
    return {"head_sha": SHA, "head_branch": "main", "pull_requests": [], **extra}


PULL = Task("pull_request", ("o/r",), pull=7, head_sha=SHA)
MAIN = Task("branch", ("o/r",), head_sha=SHA, branch="main")
IN_PULL = {"pull_requests": [{"number": 7, "head": {"sha": SHA}}]}


@pytest.mark.parametrize(
    ("name", "payload", "task"),
    [
        ("pull_request", pull("opened"), PULL),
        ("pull_request", pull("synchronize"), PULL),
        ("pull_request", pull("reopened"), PULL),
        ("push", event(ref="refs/heads/main", after=SHA), MAIN),
        ("check_suite", event(action="rerequested", check_suite=suite(**IN_PULL)), PULL),
        ("check_suite", event(action="rerequested", check_suite=suite()), MAIN),
        ("check_run", event(action="rerequested", check_run={"check_suite": suite()}), MAIN),
        ("installation", event(action="created", repositories=[REPO]), Task("add", ("o/r",))),
        ("installation", event(action="deleted"), Task("remove_all")),
        (
            "installation_repositories",
            event(action="added", repositories_added=[REPO]),
            Task("add", ("o/r",)),
        ),
        (
            "installation_repositories",
            event(action="removed", repositories_removed=[REPO]),
            Task("remove", ("o/r",)),
        ),
    ],
)
def test_an_event_asks_for_its_task(name: str, payload: dict[str, Any], task: Task) -> None:
    found = dispatch(name, payload, installation=9)
    assert found == task
    assert Task.of_payload(task.as_payload()) == task


@pytest.mark.parametrize(
    ("name", "payload", "reason"),
    [
        ("ping", {"zen": "x"}, "ping"),
        ("issues", event(action="opened"), "event_not_handled"),
        ("pull_request", pull("labeled"), "nothing_to_do"),
        ("pull_request", pull("closed"), "nothing_to_do"),
        ("push", event(ref="refs/heads/topic", after=SHA), "nothing_to_do"),
        ("push", event(ref="refs/tags/main", after=SHA), "nothing_to_do"),
        ("push", event(ref="refs/heads/main", after="0" * 40, deleted=True), "nothing_to_do"),
        ("check_suite", event(action="completed", check_suite=suite()), "nothing_to_do"),
        ("check_suite", event(action="rerequested", check_suite=suite(head_branch="topic")),
         "nothing_to_do"),
        ("pull_request", {**pull("opened"), "installation": {"id": 10}}, "other_installation"),
        ("pull_request", {**pull("opened"), "repository": {"full_name": "o/r/../x"}},
         "payload_not_understood"),
        ("push", event(ref="refs/heads/main", after="--upload-pack=id"), "payload_not_understood"),
        ("push", {"ref": "refs/heads/main"}, "payload_not_understood"),
        ("push", ["a list"], "payload_not_understood"),
        ("push", None, "payload_not_understood"),
    ],
)  # fmt: skip
def test_everything_else_asks_for_nothing(name: str, payload: Any, reason: str) -> None:
    assert dispatch(name, payload, installation=9) == Nothing(reason)


def test_a_delivery_counts_once_an_hour() -> None:
    now = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
    assert not is_replay(None, now)
    assert is_replay(now, now) and is_replay(now - timedelta(minutes=59), now)
    assert not is_replay(now - timedelta(hours=1), now)
