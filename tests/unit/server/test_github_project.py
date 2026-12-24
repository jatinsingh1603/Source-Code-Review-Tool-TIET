"""A repository of the GitHub App has one project, whoever asks first (#276)."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event, select

pytest.importorskip("fastapi")

from codekavach.server.config import ServerConfig
from codekavach.server.db.models import Project
from codekavach.server.db.tenancy import DEFAULT_TENANT
from codekavach.server.jobs.github import project_of
from codekavach.server.state import ServerState

pytestmark = pytest.mark.unit
HOST = "https://github.com"


@pytest.fixture
def state(tmp_path: Path) -> Iterator[ServerState]:
    server = ServerState(ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1))
    server.bootstrap()
    yield server
    server.close()


def ids(state: ServerState) -> list[str]:
    with state.db.transaction() as session:
        return list(session.scalars(select(Project.id).where(Project.source_type == "github")))


def test_two_first_events_at_once_make_one_project(state: ServerState) -> None:
    others: list[str] = []
    asked = False

    def between(_mapper: Any, _connection: Any, _target: Any) -> None:
        # The other worker asked after this one looked, and is done before this one writes.
        nonlocal asked
        if not asked:
            asked = True
            others.append(project_of(state, HOST, "o/r"))

    event.listen(Project, "before_insert", between)
    try:
        mine = project_of(state, HOST, "o/r")
    finally:
        event.remove(Project, "before_insert", between)
    assert others == [mine]
    assert ids(state) == [mine]


def test_a_project_made_between_two_questions_is_not_taken_for_a_moved_one(
    state: ServerState,
) -> None:
    others: list[str] = []
    asked = False

    def after(_c: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        nonlocal asked
        if not asked and "lower(projects.source_url)" in statement:
            asked = True
            others.append(project_of(state, HOST, "o/r"))

    event.listen(state.db.engine, "after_cursor_execute", after)
    mine = project_of(state, HOST, "o/r")
    assert others == [mine]
    assert ids(state) == [mine]


def test_the_project_is_found_again_and_a_moved_one_is_left_alone(state: ServerState) -> None:
    first = project_of(state, HOST, "o/r")
    assert project_of(state, HOST, "O/R") == first
    with state.db.transaction() as session:
        session.get_one(Project, first).source_url = f"{HOST}/o/renamed"
    second = project_of(state, HOST, "o/r")
    assert second != first
    assert project_of(state, HOST, "o/renamed") == first
    assert set(ids(state)) == {first, second}


def test_a_project_a_person_made_for_the_repository_is_used(state: ServerState) -> None:
    with state.db.transaction() as session:
        session.add(Project(id="prj_mine", name="Mine", source_type="github",
                            source_url=f"{HOST}/o/r", tenant_id=DEFAULT_TENANT))  # fmt: skip
    assert project_of(state, HOST, "o/r") == "prj_mine"
