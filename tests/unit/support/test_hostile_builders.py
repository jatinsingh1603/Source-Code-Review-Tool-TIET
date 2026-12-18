"""Every hostile builder writes only under the path it is given (#289).

A builder that wrote outside its temporary root would make the hostile suites leave files
behind or, worse, plant them in the checkout. Each builder runs in a fresh root inside a
sentinel directory, and nothing may appear beside that root. Symbolic links a builder creates
may point outside on purpose (``symlink_escape``); what is checked is where files are written.
"""

from pathlib import Path

import pytest

from tests.support.hostile import HOSTILE_BUILDERS, many_entries_tar, tar_gz_bomb, zip_bomb


@pytest.mark.parametrize("name", sorted(HOSTILE_BUILDERS))
def test_the_builder_writes_only_under_its_root(tmp_path: Path, name: str) -> None:
    root = tmp_path / "root"
    root.mkdir()
    before = {p.name for p in tmp_path.iterdir()}
    project = HOSTILE_BUILDERS[name](root)
    assert {p.name for p in tmp_path.iterdir()} == before
    assert project.resolve().is_relative_to(root.resolve())
    assert any(project.iterdir()), name


@pytest.mark.parametrize(
    ("build", "name"),
    [
        (zip_bomb, "bomb.zip"),
        (tar_gz_bomb, "bomb.tar.gz"),
        (lambda p: many_entries_tar(p, 50), "m.tar"),
    ],
)
def test_the_archive_builders_write_one_file(tmp_path: Path, build: object, name: str) -> None:
    target = tmp_path / name
    build(target)  # type: ignore[operator]
    assert [p.name for p in tmp_path.iterdir()] == [name]
    assert target.stat().st_size < 1024 * 1024  # the bomb is small on disk
