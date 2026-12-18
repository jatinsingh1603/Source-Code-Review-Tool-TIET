"""Hostile repositories through ingest and parse: skip or report, never crash, follow or fetch.

Issue E40-01 (#289). Each builder of ``tests/support/hostile.py`` writes a project with one
ordinary file beside the hostile part. The ingest and parse stages must finish inside a budget,
keep the ordinary file, write nothing outside the scan's own state, open no socket (so no
submodule or large-file object is fetched), prepare no provider payload, and leave no text from
outside the project anywhere in the scan's state. The prompt-injection case is also scanned end to
end, with the model stages, in ``tests/integration/test_hostile_repository.py``.
"""

import socket
from collections.abc import Callable
from pathlib import Path

import pytest

from codekavach.config import load_settings
from codekavach.core.models import ScanStatus
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import ScanOutcome, run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.ingest.models import SourceFile
from tests.support.hostile import HOSTILE_BUILDERS, OUTSIDE_MARKER, has_git
from tests.support.ingest import SALT_HEX, stages_registry
from tests.support.perf import budget, measure

NEEDS_GIT = {"submodule_and_symlink_repo"}


def _files_under(root: Path, *skip: Path) -> set[str]:
    return {
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if not any(p.is_relative_to(s) for s in skip) and (p.is_file() or p.is_symlink())
    }


def _scan(tmp_path: Path, project: Path) -> ScanOutcome:
    loaded = load_settings(target=project, env={"CODEKAVACH_HOME": str(tmp_path / "home")})
    return run_scan(
        loaded,
        str(project),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry("ingest", "parse"),
        persist=False,
    )


def _refuse(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("a socket was opened")


@pytest.mark.parametrize("name", sorted(HOSTILE_BUILDERS))
def test_a_hostile_repository_is_skipped_or_reported_never_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    if name in NEEDS_GIT and not has_git():
        pytest.skip("git is not installed")
    builder: Callable[[Path], Path] = HOSTILE_BUILDERS[name]
    project = builder(tmp_path / "src")
    before = _files_under(tmp_path, tmp_path / "home")
    monkeypatch.setattr(socket, "socket", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)

    outcomes: list[ScanOutcome] = []
    elapsed = measure(lambda: outcomes.append(_scan(tmp_path, project)), repeat=1)

    outcome = outcomes[0]
    assert elapsed < budget(60), f"{name}: the scan took {elapsed:.1f}s"
    assert outcome.scan.status is ScanStatus.COMPLETED, name
    state = Path(outcome.state_dir)
    after = _files_under(tmp_path, tmp_path / "home", state)
    assert after == before, "a file was written outside the scan's own state"
    store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
    assert not store.has(keys.PAYLOADS_SANITISED)
    paths = [f.path for f in store.get_list(keys.FILES, SourceFile)]
    assert "ok.py" in paths, f"{name}: the ordinary file was lost"
    assert not any(p.startswith(("linked", "a/to_b", "b/to_a", "self")) for p in paths), paths
    assert not any(p.count("/") >= 25 for p in paths), "the walk went past the depth limit"
    if name == "deep_tree":
        coverage = store.get_json(keys.INGEST_COVERAGE)
        assert isinstance(coverage, dict)
        skipped = coverage["skipped"]
        assert isinstance(skipped, dict)
        assert skipped.get("too_deep") == 1, "the depth cut was not reported"
    for state_file in state.rglob("*"):
        if state_file.is_file():
            assert OUTSIDE_MARKER.encode() not in state_file.read_bytes(), state_file.name


@pytest.mark.parametrize("name", sorted(HOSTILE_BUILDERS))
def test_every_builder_writes_only_under_its_root(tmp_path: Path, name: str) -> None:
    if name in NEEDS_GIT and not has_git():
        pytest.skip("git is not installed")
    root = tmp_path / "root"
    project = HOSTILE_BUILDERS[name](root)
    assert project.is_relative_to(root)
    assert {p.name for p in tmp_path.iterdir()} == {"root"}
    assert (project / "ok.py").is_file()
