"""The fuzzing targets run on a short budget, and every committed crash input is replayed."""

from pathlib import Path

import pytest

from tests.fuzz.runner import engine, run_hypothesis
from tests.fuzz.targets import SEEDS, TARGETS

CORPUS = Path(__file__).resolve().parent / "corpus"
REPLAY = sorted(
    (path.parent.name, path)
    for path in CORPUS.glob("*/*")
    if path.is_file() and path.suffix != ".md"
)


@pytest.mark.parametrize("name", list(TARGETS))
def test_each_target_survives_a_short_run(name: str) -> None:
    run_hypothesis(name, TARGETS[name], examples=40)


@pytest.mark.parametrize("name", list(TARGETS))
def test_each_target_accepts_its_seeds(name: str) -> None:
    for seed in SEEDS[name]:
        TARGETS[name](seed)


@pytest.mark.parametrize(("name", "path"), REPLAY, ids=[f"{n}/{p.name}" for n, p in REPLAY])
def test_the_crash_corpus_replays(name: str, path: Path) -> None:
    TARGETS[name](path.read_bytes())


def test_every_corpus_directory_names_a_target() -> None:
    assert {path.name for path in CORPUS.iterdir() if path.is_dir()} <= set(TARGETS)


def test_the_runner_names_its_engine() -> None:
    assert engine() in {"atheris", "hypothesis"}


def test_a_broken_target_is_reported() -> None:
    def broken(data: bytes) -> None:
        assert len(data) < 2  # every run draws a longer input, so this fails without luck

    with pytest.raises(AssertionError):
        run_hypothesis("placeholder", broken, examples=200)
