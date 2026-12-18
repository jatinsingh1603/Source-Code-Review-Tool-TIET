"""The four renamer properties over real-world code, the nightly tier of E28-02.

The archives pinned in ``tests/privacy/real_corpus.json`` are fetched before the run with
``python -m tests.support.real_corpus fetch DIR`` and named by ``CODEKAVACH_REAL_CORPUS``; without
it the real-world tests skip, so the pull-request run stays offline. The tests that check the
reader itself run every time on archives built here.
"""

import hashlib
import io
import os
import tarfile
from collections.abc import Callable
from pathlib import Path

import pytest

from codekavach.core.models import Language
from tests.privacy.test_renamer_fuzz import assert_renames_well
from tests.support.real_corpus import Archive, CorpusError, archives, sources

pytestmark = pytest.mark.privacy

LANGUAGES = {"python": Language.PYTHON, "javascript": Language.JAVASCRIPT}
FETCHED = os.environ.get("CODEKAVACH_REAL_CORPUS")


@pytest.mark.slow
@pytest.mark.skipif(not FETCHED, reason="set CODEKAVACH_REAL_CORPUS to a fetched corpus")
@pytest.mark.parametrize("archive", archives(), ids=lambda a: a.name)
def test_real_world_files_keep_the_four_properties(archive: Archive) -> None:
    read, failed = failures(archive, Path(str(FETCHED)))
    assert read, f"{archive.name}: no source file read"
    assert not failed, failed


Check = Callable[..., None]


def failures(
    archive: Archive, directory: Path, check: Check = assert_renames_well
) -> tuple[int, list[str]]:
    """Files read, and one line per failing member naming it and the report directory."""
    read, failed = 0, []
    for member, text in sources(archive, directory):
        read += 1
        try:
            check(LANGUAGES[archive.language], text, path=member)
        except AssertionError as error:  # the report message names a directory, never the source
            failed.append(f"{member}: {str(error).splitlines()[0]}")
    return read, failed


def test_every_pin_is_https_with_a_digest_and_a_licence() -> None:
    pinned = archives()
    assert {a.language for a in pinned} == set(LANGUAGES)
    for archive in pinned:
        assert archive.url.startswith("https://")
        assert len(archive.sha256) == 64
        assert archive.licence in {"MIT", "BSD-3-Clause", "BSD-2-Clause", "Apache-2.0", "ISC"}


def _archive(tmp_path: Path, members: dict[str, bytes]) -> Archive:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    data = buffer.getvalue()
    archive = Archive("pkg-1.0", "python", "MIT", "https://example.invalid/p.tgz", "")
    archive = Archive(**{**archive.__dict__, "sha256": hashlib.sha256(data).hexdigest()})
    (tmp_path / archive.filename).write_bytes(data)
    return archive


def test_the_reader_keeps_source_files_only(tmp_path: Path) -> None:
    archive = _archive(tmp_path, {"pkg/a.py": b"x = 1\n", "pkg/README.md": b"# r\n"})
    assert list(sources(archive, tmp_path)) == [("pkg/a.py", "x = 1\n")]


def test_an_archive_that_differs_from_its_pin_is_refused(tmp_path: Path) -> None:
    archive = _archive(tmp_path, {"pkg/a.py": b"x = 1\n"})
    (tmp_path / archive.filename).write_bytes(b"tampered")
    with pytest.raises(CorpusError, match="digest"):
        list(sources(archive, tmp_path))


@pytest.mark.parametrize("name", ["../escape.py", "/abs.py", "pkg/../../up.py"])
def test_a_member_that_climbs_out_is_refused(tmp_path: Path, name: str) -> None:
    archive = _archive(tmp_path, {name: b"x = 1\n"})
    with pytest.raises(CorpusError, match="unsafe"):
        list(sources(archive, tmp_path))


def test_a_real_world_failure_names_the_member_not_the_source(tmp_path: Path) -> None:
    archive = _archive(tmp_path, {"pkg/a.py": b"def hidden_value_name():\n    return 1\n"})

    def skips_one(language: Language, text: str, *, path: str) -> None:
        raise AssertionError("renamer properties failed: ['survival']; source and diff in /tmp/x")

    read, failed = failures(archive, tmp_path, skips_one)
    assert read == 1
    assert failed == [
        "pkg/a.py: renamer properties failed: ['survival']; source and diff in /tmp/x"
    ]
    assert "hidden_value_name" not in str(failed)


def test_the_real_world_corpus_passes_when_fetched(tmp_path: Path) -> None:
    archive = _archive(tmp_path, {"pkg/a.py": b"def total(items):\n    return sum(items)\n"})
    assert failures(archive, tmp_path) == (1, [])
