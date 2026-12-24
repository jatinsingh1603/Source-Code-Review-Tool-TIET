"""The discovery plan: which functions, in which order, and which never (issue 247)."""

import pytest

from codekavach.config.models.llm import LLMSettings
from codekavach.core.models import CandidateKind, Location
from codekavach.core.models.discovery import EntryKind, ReachableFunction
from codekavach.privacy.slicing.discovery import plan_discovery
from codekavach.privacy.slicing.index import ParseIndex
from tests.support.factories import make_candidate
from tests.support.slicing import make_index

SOURCE = """\
def digest(value):
    return hashlib.sha256(value) or hashlib.md5(value)


def run(value):
    log(value)
    open(value)
    subprocess.run(value)


def query(value):
    cursor.execute(value)


def plain(value):
    return value


def handler(value):
    return plain(value)
"""
LINES = {"digest": (1, 2), "run": (5, 8), "query": (11, 12), "plain": (15, 16), "handler": (19, 20)}


def reach(
    name: str, entry: EntryKind = "http_handler", calls: int = 0, path: str = "app/a.py"
) -> ReachableFunction:
    start, end = LINES[name]
    place = Location(path=path, start_line=start, end_line=end)
    return ReachableFunction(function=name, location=place, entry=entry, calls=calls)


@pytest.fixture
def index() -> ParseIndex:
    return make_index({"app/a.py": SOURCE, "app/b.py": SOURCE})


def rules(plan: tuple[object, ...]) -> list[tuple[str, int]]:
    return [(c.rule_id, c.locations[0].start_line) for c in plan]  # type: ignore[attr-defined]


def test_a_function_is_planned_once_for_the_worst_call_it_makes(index: ParseIndex) -> None:
    plan = plan_discovery(index, [reach("run")], [], limit=9)
    assert rules(plan) == [("discovery.process", 8)]
    assert plan[0].kind is CandidateKind.HOTSPOT and plan[0].message == ""


def test_exposure_then_family_then_distance_decide_the_order(index: ParseIndex) -> None:
    reachable = [
        reach("query", "cli_entry"),
        reach("digest", calls=1),
        reach("run", calls=4),
        reach("query", calls=2, path="app/b.py"),
        reach("run", calls=2, path="app/b.py"),
        reach("handler"),
    ]
    plan = plan_discovery(index, reachable, [], limit=9)
    assert [(c.rule_id, c.locations[0].path) for c in plan] == [
        ("discovery.process", "app/b.py"),
        ("discovery.process", "app/a.py"),
        ("discovery.database", "app/b.py"),
        ("discovery.cryptography", "app/a.py"),
        ("discovery.entry-point", "app/a.py"),
        ("discovery.database", "app/a.py"),  # a command line is less exposed than a route
    ]
    assert plan_discovery(index, reversed(reachable), [], limit=2) != ()
    first = [c.fingerprint for c in plan_discovery(index, reachable, [], limit=2)]
    again = [c.fingerprint for c in plan_discovery(index, reversed(reachable), [], limit=2)]
    assert first == again == [c.fingerprint for c in plan[:2]]


def test_a_reachable_function_without_a_marked_call_is_left_out(index: ParseIndex) -> None:
    assert plan_discovery(index, [reach("plain", calls=1)], [], limit=9) == ()


def test_what_a_finding_covers_is_not_looked_at_again(index: ParseIndex) -> None:
    at = (Location(path="app/a.py", start_line=8, end_line=8),)
    code = make_candidate(locations=at, taint_path=None)
    secret = make_candidate(locations=at, taint_path=None, kind=CandidateKind.SECRET)
    assert plan_discovery(index, [reach("run")], [code], limit=9) == ()
    assert len(plan_discovery(index, [reach("run")], [secret], limit=9)) == 1


def test_excluded_files_and_a_zero_limit_plan_nothing(index: ParseIndex) -> None:
    closed = index.withholding(lambda path: path == "app/a.py")
    reachable = [reach("run"), reach("run", path="app/b.py")]
    (only,) = plan_discovery(closed, reachable, [], limit=9)
    assert only.locations[0].path == "app/b.py"
    assert plan_discovery(index, reachable, [], limit=9, allowed=lambda _: False) == ()
    assert plan_discovery(index, reachable, [], limit=0) == ()


@pytest.mark.parametrize(
    ("changes", "reviewed", "room"),
    [
        ({}, 0, 20),
        ({"discovery_limit": 5}, 0, 5),
        ({"task_shares": {"discover": 0.01}}, 0, 5),
        ({"defence": {"max_candidates_per_scan": 40}}, 0, 10),
        ({}, 495, 5),
        ({}, 500, 0),
    ],
)
def test_the_room_for_discovery(changes: dict[str, object], reviewed: int, room: int) -> None:
    settings = LLMSettings.model_validate({"tasks": ["triage", "discover"], **changes})
    assert settings.discovery_room(reviewed) == room


def test_discovery_is_off_by_default_and_for_a_review_on_demand() -> None:
    on = LLMSettings.model_validate({"tasks": ["discover"]})
    assert on.discovers and not LLMSettings().discovers
    for off in ({"review_only": ["x"]}, {"enabled": False}, {"discovery_limit": 0}):
        assert not LLMSettings.model_validate({"tasks": ["discover"], **off}).discovers
