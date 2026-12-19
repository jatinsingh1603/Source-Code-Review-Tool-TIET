"""Unpacking a fetched corpus: hostile archives are refused and the cache stays empty (E36-01)."""

import hashlib
import io
import stat
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from codekavach.config.models.root import Settings
from codekavach.eval.datasets.cache import ensure
from codekavach.eval.datasets.registry import DATASETS, DatasetSpec


def settings(tmp_path: Path) -> Settings:
    return Settings.model_validate(
        {"eval": {"cache_dir": str(tmp_path / "cache")}, "ingest": {"max_archive_ratio": 20}}
    )


def spec(data: bytes, name: str) -> DatasetSpec:
    base = DATASETS["owasp-benchmark-python"].model_dump()
    base.update(
        id="hostile",
        artefacts=[
            {
                "url": f"https://example.invalid/{name}",
                "sha256": hashlib.sha256(data).hexdigest(),
                "size_bytes": len(data),
            }
        ],
    )
    return DatasetSpec.model_validate(base)


def zipped(*members: tuple[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        for name, data in members:
            bundle.writestr(name, data)
    return buffer.getvalue()


def symlinked() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        bundle.writestr(info, "/etc/passwd")
    return buffer.getvalue()


def tar_with_link() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as bundle:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../outside"
        bundle.addfile(info)
    return buffer.getvalue()


HOSTILE: dict[str, tuple[str, Callable[[], bytes]]] = {
    "absolute member": ("a.zip", lambda: zipped(("/etc/evil", b"x"))),
    "dot-dot member": ("b.zip", lambda: zipped(("../evil", b"x"))),
    "symlink member": ("c.zip", symlinked),
    "tar symlink member": ("d.tar", tar_with_link),
    "high compression ratio": ("e.zip", lambda: zipped(("big.txt", b"0" * 5_000_000))),
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_a_hostile_archive_is_refused_and_nothing_lands_in_the_cache(
    tmp_path: Path, case: str
) -> None:
    name, build = HOSTILE[case]
    data = build()
    downloads = tmp_path / "cache" / "hostile" / "downloads"
    downloads.mkdir(parents=True)
    (downloads / name).write_bytes(data)
    with pytest.raises(Exception):  # noqa: B017 - the ingest extractor's own errors
        ensure(spec(data, name), settings=settings(tmp_path))
    for meta in (tmp_path / "cache" / "hostile").iterdir():
        if meta.name != "downloads":
            assert list(meta.iterdir()) == []  # the staging directory was removed
    assert not list((tmp_path / "cache" / "hostile").rglob("corpus"))
    assert not (tmp_path / "etc").exists() and not (tmp_path / "evil").exists()


def test_a_benign_archive_extracts(tmp_path: Path) -> None:
    data = zipped(("app/a.py", b"x = 1\n"))
    downloads = tmp_path / "cache" / "hostile" / "downloads"
    downloads.mkdir(parents=True)
    (downloads / "ok.zip").write_bytes(data)
    root = ensure(spec(data, "ok.zip"), settings=settings(tmp_path))
    assert (root.path / "app" / "a.py").read_text(encoding="utf-8") == "x = 1\n"
