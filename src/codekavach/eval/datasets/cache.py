"""Materialise a registered corpus in the local cache, verified, with its records beside it.

Owning epic: E36.

``ensure(spec, settings=...)`` returns a ``CorpusRoot``: the directory to scan and the metadata
directory ``<cache_dir>/<dataset id>/<sha256[:12]>/`` that holds ``SOURCE.json`` (where the corpus
came from, its checksum and when it was materialised) and ``LICENCE.txt`` (the SPDX id, the
homepage and whether the corpus may appear in a published artefact).

* An ``in_repo`` corpus is used where it is; its checksum is the digest of its file tree.
* An ``access_controlled`` corpus is refused with its agreement named; nothing is fetched.
* A ``fetch`` corpus is used from archives in ``<cache_dir>/<id>/downloads/``. A missing archive is
  downloaded by ``codekavach.eval.datasets.fetch.DatasetFetcher`` only when ``eval.allow_download``
  is true, ``eval.offline_only`` is false and the host is in ``eval.download_hosts``. Each
  archive's SHA-256 is checked against the registry before anything is unpacked, and a mismatch
  leaves the cache untouched. Unpacking goes through ``codekavach.ingest.sources.archive``'s
  ``safe_extract`` with the ``[ingest]`` limits (no absolute or ``..`` names, no links, bounded
  count, size, depth and compression ratio), into a temporary directory that is renamed into place
  only once every archive has been unpacked. A corpus that is one plain file is copied. When an
  archive is missing, ``ensure`` refuses with the reason: ``eval.allow_download`` is off,
  ``eval.offline_only`` is on, or no checksum is pinned for the corpus, with the path to place the
  archive at. No module here opens a socket; the fetcher does.

``load_truth`` reads the corpus's ground truth through the layouts of ``codekavach.eval.datasets``
and caches it as ``ground-truth.jsonl`` plus a ``.sha256`` that also names the adapter version, so a
second run skips parsing and a changed corpus or adapter invalidates the cache.
"""

import hashlib
import json
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final

import platformdirs

from codekavach import __version__
from codekavach.config.models.root import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import Language
from codekavach.core.models.location import CodeRegion
from codekavach.core.resources import shipped_dir
from codekavach.eval.datasets.layouts import Dataset, DatasetError, load_dataset
from codekavach.eval.datasets.registry import DatasetSpec
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet
from codekavach.ingest.limits import IngestLimits, effective_ingest
from codekavach.ingest.sources.archive import safe_extract

if TYPE_CHECKING:
    from codekavach.eval.datasets.fetch import DatasetFetcher

_log = get_logger(__name__)

SOURCE_FILE: Final = "SOURCE.json"
LICENCE_FILE: Final = "LICENCE.txt"
TRUTH_CACHE: Final = "ground-truth.jsonl"
ADAPTER_VERSION: Final = "2"
_CHUNK: Final = 1 << 20
_SKIPPED_PARTS: Final = frozenset({".git", "node_modules", "__pycache__"})


class CorpusError(DatasetError):
    """The corpus cannot be used: refused by a setting or an agreement, or its checksum is wrong."""


@dataclass(frozen=True, slots=True)
class CorpusRoot:
    """A verified corpus: ``path`` to scan, ``meta`` holding its source and licence records."""

    dataset_id: str
    path: Path
    meta: Path
    sha256: str
    cache_hit: bool = False

    @property
    def source_file(self) -> Path:
        """Where the corpus came from, its checksum and when it was materialised."""
        return self.meta / SOURCE_FILE

    @property
    def licence_file(self) -> Path:
        """The SPDX id, homepage and redistribution note of the corpus."""
        return self.meta / LICENCE_FILE


def cache_root(settings: Settings) -> Path:
    """``eval.cache_dir``, or ``eval`` under the user cache directory of CodeKavach."""
    configured = settings.eval.cache_dir
    return (
        configured
        if configured is not None
        else Path(platformdirs.user_cache_dir("codekavach")) / "eval"
    )


def file_sha256(path: Path) -> str:
    """The SHA-256 of one file, read in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def tree_sha256(root: Path) -> str:
    """A digest of every regular file under ``root``: relative path and content, in sorted order."""
    digest = hashlib.sha256()
    files = sorted(
        path
        for path in root.rglob("*")
        if path.is_file() and not path.is_symlink() and _SKIPPED_PARTS.isdisjoint(path.parts)
    )
    for path in files:
        relative = path.relative_to(root).as_posix()
        digest.update(relative.encode("utf-8") + b"\0" + file_sha256(path).encode("ascii") + b"\n")
    return digest.hexdigest()


def ensure(
    spec: DatasetSpec,
    *,
    settings: Settings,
    repo_root: Path | None = None,
    fetcher: "DatasetFetcher | None" = None,
) -> CorpusRoot:
    """The verified corpus of ``spec``; see the module docstring for what each mode does.

    Raises:
        CorpusError: the corpus is refused, missing, or fails its checksum.
    """
    if spec.distribution == "access_controlled":
        raise CorpusError(
            f"{spec.id} is access-controlled and is never downloaded: {spec.access_note}"
        )
    if spec.distribution == "in_repo":
        return _ensure_in_repo(spec, settings, repo_root)
    return _ensure_fetched(spec, settings, fetcher)


def _ensure_in_repo(spec: DatasetSpec, settings: Settings, repo_root: Path | None) -> CorpusRoot:
    if spec.in_repo_path is None:
        raise CorpusError(f"{spec.id} is in_repo but names no path")
    found = repo_root / spec.in_repo_path if repo_root else shipped_dir(spec.in_repo_path)
    if found is None or not found.is_dir():
        raise CorpusError(
            f"{spec.id} is not in this installation (a checkout has it at {spec.in_repo_path})"
        )
    path = found.resolve()
    sha = tree_sha256(path)
    meta = cache_root(settings) / spec.id / sha[:12]
    root = CorpusRoot(spec.id, path, meta, sha, cache_hit=(meta / SOURCE_FILE).is_file())
    _write_records(root, spec, source=spec.in_repo_path)
    return root


def _ensure_fetched(
    spec: DatasetSpec, settings: Settings, fetcher: "DatasetFetcher | None"
) -> CorpusRoot:
    from codekavach.eval.datasets.fetch import DatasetFetcher  # noqa: PLC0415

    base = cache_root(settings) / spec.id
    downloads = base / "downloads"
    missing = [a for a in spec.artefacts if not (downloads / a.filename).is_file()]
    if not spec.artefacts or (
        missing and (not settings.eval.allow_download or settings.eval.offline_only)
    ):
        raise CorpusError(_missing_reason(spec, settings, downloads))
    pull = fetcher or DatasetFetcher.from_settings(settings)
    for artefact in missing:
        try:
            pull.fetch(artefact, downloads / artefact.filename)
        except DatasetError as error:
            raise CorpusError(f"{spec.id}: {error}") from None
    for artefact in spec.artefacts:
        archive = downloads / artefact.filename
        actual = file_sha256(archive)
        if actual != artefact.sha256:
            raise CorpusError(
                f"{artefact.filename} of {spec.id} does not match its pinned checksum; "
                "it was not unpacked and the cache is unchanged"
            )
    sha = hashlib.sha256("".join(a.sha256 for a in spec.artefacts).encode("ascii")).hexdigest()
    meta = base / sha[:12]
    corpus = meta / "corpus"
    hit = corpus.is_dir()
    if not hit:
        _unpack(spec, downloads, meta, settings)
    root = CorpusRoot(spec.id, corpus, meta, sha, cache_hit=hit and not missing)
    _write_records(root, spec, source=", ".join(a.url for a in spec.artefacts))
    return root


def _missing_reason(spec: DatasetSpec, settings: Settings, downloads: Path) -> str:
    if not settings.eval.allow_download:
        return (
            f"{spec.id} is not in the cache and eval.allow_download is false; "
            f"set it, or place the archive in {downloads}"
        )
    if settings.eval.offline_only:
        return (
            f"{spec.id} is not in the cache and eval.offline_only is true; "
            f"place the archive in {downloads}"
        )
    return (
        f"{spec.id} has no pinned archive checksum in the registry yet, so it is refused; "
        f"place a verified copy in {downloads}"
    )


def _unpack(spec: DatasetSpec, downloads: Path, meta: Path, settings: Settings) -> None:
    meta.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".unpack-", dir=meta))
    try:
        target = staging / "corpus"
        limits = IngestLimits.from_settings(effective_ingest(settings))
        for index, artefact in enumerate(spec.artefacts):
            part = staging / f"part-{index}"
            if not artefact.packed:
                target.mkdir(exist_ok=True)
                shutil.copyfile(downloads / artefact.filename, target / artefact.filename)
                continue
            safe_extract(downloads / artefact.filename, part, limits)
            source = part / artefact.member_prefix if artefact.member_prefix else part
            if not source.is_dir():
                raise CorpusError(
                    f"{artefact.filename} has no {artefact.member_prefix!r} directory"
                )
            shutil.copytree(source, target, dirs_exist_ok=True, symlinks=False)
        target.replace(meta / "corpus")
    except Exception as error:
        _log.warning("eval_corpus_unpack_failed", dataset=spec.id, reason=type(error).__name__)
        raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _write_records(root: CorpusRoot, spec: DatasetSpec, *, source: str) -> None:
    root.meta.mkdir(parents=True, exist_ok=True)
    record = {
        "dataset": spec.id,
        "source": source,
        "sha256": root.sha256,
        "materialised": datetime.now(UTC).isoformat(timespec="seconds"),
        "tool_version": __version__,
    }
    root.source_file.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    publish = "may appear" if spec.may_publish else "must not appear"
    root.licence_file.write_text(
        f"SPDX-License-Identifier: {spec.spdx_licence}\n"
        f"Homepage: {spec.homepage or 'not recorded'}\n"
        f"Redistribution: this corpus {publish} in a published artefact of CodeKavach.\n",
        encoding="utf-8",
    )


def verify(root: CorpusRoot) -> bool:
    """Whether the corpus still has the checksum recorded in its ``SOURCE.json``."""
    try:
        recorded = json.loads(root.source_file.read_text(encoding="utf-8"))["sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    if root.path.parent == root.meta:
        return isinstance(recorded, str) and recorded == root.sha256 and root.path.is_dir()
    return isinstance(recorded, str) and tree_sha256(root.path) == recorded


def _language(value: str) -> Language:
    try:
        return Language(value)
    except ValueError:
        return Language.UNKNOWN


def truth_from_dataset(dataset: Dataset, *, dataset_id: str) -> GroundTruthSet:
    """The ``GroundTruthSet`` of a dataset read by ``codekavach.eval.datasets``."""
    items = [
        GroundTruthItem(
            id=item.id,
            dataset=dataset_id,
            path=item.file,
            region=None if item.line <= 0 else CodeRegion(start_line=item.line, end_line=item.line),
            cwe=item.cwe or None,
            label="vulnerable" if item.kind == "vulnerability" else "safe",
            language=_language(item.language),
            metadata={"class": item.cls} if item.cls else {},
        )
        for item in dataset.truth
    ]
    return GroundTruthSet(items)


def load_truth(
    root: CorpusRoot,
    *,
    parse: "Callable[[CorpusRoot], GroundTruthSet] | None" = None,
    adapter: str = "layouts",
) -> GroundTruthSet:
    """The corpus's ground truth, from ``ground-truth.jsonl`` when that cache is still valid.

    ``parse`` is the dataset's adapter (``codekavach.eval.datasets.truth.parser_for``); without it
    the generic layouts are used. The stamp names the corpus checksum, the adapter and its version,
    so a changed corpus or adapter invalidates the cache.
    """
    cached = root.meta / TRUTH_CACHE
    stamp = root.meta / f"{TRUTH_CACHE}.sha256"
    name = getattr(parse, "adapter_name", adapter) if parse else "layouts"
    expected = f"{root.sha256} adapter={name}@{ADAPTER_VERSION}\n"
    if cached.is_file() and stamp.is_file() and stamp.read_text(encoding="utf-8") == expected:
        return GroundTruthSet.load_jsonl(cached)
    if parse is not None:
        truth = parse(root)
    else:
        truth = truth_from_dataset(load_dataset(root.path), dataset_id=root.dataset_id)
    root.meta.mkdir(parents=True, exist_ok=True)
    truth.save_jsonl(cached)
    stamp.write_text(expected, encoding="utf-8")
    return truth
