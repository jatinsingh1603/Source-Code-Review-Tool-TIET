"""Rendering reports away from the request: one render per file, progress, failures, lanes."""

import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from codekavach.server.jobs.reports import ReportRunner, ReportTask


@pytest.fixture
def runner() -> Iterator[ReportRunner]:
    created = ReportRunner()
    yield created
    created.shutdown()


def test_requests_for_the_same_report_share_one_render(
    runner: ReportRunner, tmp_path: Path
) -> None:
    go = threading.Event()
    renders: list[str] = []
    target = tmp_path / "report.pdf"

    def work(task: ReportTask) -> Path:
        task.step("pdf", 1, 3)
        renders.append(task.format)
        assert go.wait(30)
        return target

    first = runner.start(target, "pdf", work)
    assert not runner.wait(target, first, 0.05)
    second = runner.start(target, "pdf", work)
    assert second is first
    progress = second.progress()
    assert (progress["state"], progress["rendering"]) == ("rendering", "pdf")
    assert (progress["rendered"], progress["total"]) == (1, 3)
    go.set()
    assert runner.wait(target, second, 30) and second.path == target
    assert renders == ["pdf"]
    assert runner.start(target, "pdf", lambda _task: target) is not first


def test_a_quick_format_does_not_wait_for_a_slow_one(runner: ReportRunner, tmp_path: Path) -> None:
    go = threading.Event()

    def slow(_task: ReportTask) -> Path:
        assert go.wait(30)
        return tmp_path / "slow"

    running = runner.start(tmp_path / "a", "pdf", slow)
    queued = runner.start(tmp_path / "b", "manifest", slow)
    quick = runner.start(tmp_path / "c", "csv", lambda _task: tmp_path / "c")
    assert runner.wait(tmp_path / "c", quick, 30)
    assert queued.progress()["state"] == "queued" and not running.finished
    go.set()
    assert runner.wait(tmp_path / "b", queued, 30)


def test_a_failure_is_told_once_and_then_tried_again(runner: ReportRunner, tmp_path: Path) -> None:
    target = tmp_path / "report.csv"

    def broken(_task: ReportTask) -> Path:
        raise ValueError("text of the exception")

    task = runner.start(target, "csv", broken)
    assert task.future is not None
    task.future.result(30)
    # Nobody waited: the client that asks again gets the failure, the one after it a new render.
    told = runner.start(target, "csv", broken)
    assert told is task and told.error == "ValueError" and runner.wait(target, told, 0)
    again = runner.start(target, "csv", lambda _task: target)
    assert again is not task and runner.wait(target, again, 30) and again.error is None


def test_two_writers_of_one_file_take_turns(runner: ReportRunner, tmp_path: Path) -> None:
    order: list[str] = []
    entered = threading.Event()

    def second() -> None:
        entered.set()
        with runner.writing(tmp_path / "x"):
            order.append("second")

    with runner.writing(tmp_path / "x"), runner.writing(tmp_path / "y"):
        thread = threading.Thread(target=second)
        thread.start()
        assert entered.wait(30)
        thread.join(0.05)
        order.append("first")
    thread.join(30)
    assert order == ["first", "second"] and not runner._writers
