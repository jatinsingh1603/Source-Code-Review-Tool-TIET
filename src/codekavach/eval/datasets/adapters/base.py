"""The adapter contract, the evaluation target and the adapter lookup.

Owning epic: E36.

A ``GroundTruthAdapter`` hides a benchmark's shape (per-file labels, good and bad function pairs,
function-level pairs, pre-patch and post-patch revisions, project-level CVEs) behind two calls:
``load(root)`` returns the normalised ``GroundTruthSet`` and ``iter_targets(root)`` yields the
``EvalTarget`` units the runner scans. The runner never special-cases a dataset.

Identifiers are derived from content (``item_id``), never from iteration order, and adapters sort
their output by ``(path, start_line, id)``, so a re-fetch on another machine yields the same ids.
Line arithmetic uses ``split_lines``; ``str.splitlines`` would shift lines on form feeds.
"""

import hashlib
from collections.abc import Iterator, Mapping
from importlib import import_module
from pathlib import Path
from typing import ClassVar, Final, Protocol, runtime_checkable

from pydantic import Field

from codekavach.core.models import Language
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.location import CodeRegion
from codekavach.core.models.text import split_lines
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import LANGUAGE_BY_SUFFIX, DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet

ADAPTER_MODULES: Final[Mapping[str, str]] = {
    "kavachbank": "kavachbank",
    "owasp-benchmark": "owasp_benchmark",
    "ossf-cve-benchmark": "ossf_cve_benchmark",
    "cvefixes": "cvefixes",
    "juliet": "juliet",
    "cwe-bench-java": "cwe_bench_java",
    "reality-check": "reality_check",
    "primevul": "primevul",
    "castle": "castle",
    "eyeballvul": "eyeballvul",
    "llm-redactor": "llm_redactor",
}


class EvalTarget(KavachModel):
    """One unit the runner scans: a directory, the files that matter and the expected items."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    id: str = Field(min_length=1, max_length=160)
    root: Path
    paths: tuple[str, ...] = ()
    pair_id: str | None = None
    expected: tuple[str, ...] = ()


@runtime_checkable
class GroundTruthAdapter(Protocol):
    """One benchmark shape."""

    dataset_id: str

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """The normalised ground truth of the corpus at ``root``."""
        ...

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """The scan units of the corpus, in a deterministic order."""
        ...


def item_id(dataset: str, path: str, region: CodeRegion | None, extra: str = "") -> str:
    """``<dataset>-<sha256(path + region + extra)[:12]>``: stable across machines."""
    where = f"{region.start_line}-{region.end_line}" if region else "file"
    digest = hashlib.sha256(f"{path}\x00{where}\x00{extra}".encode()).hexdigest()[:12]
    return f"{dataset}-{digest}"


def language_of(path: str) -> Language:
    """The language a file suffix implies, ``UNKNOWN`` when none."""
    try:
        return Language(LANGUAGE_BY_SUFFIX.get(Path(path).suffix.lower(), "unknown"))
    except ValueError:
        return Language.UNKNOWN


def point(line: int) -> CodeRegion | None:
    """A one-line region, or ``None`` for a file-level label (line 0 or less)."""
    return CodeRegion(start_line=line, end_line=line) if line > 0 else None


def read_lines(path: Path) -> list[str]:
    """The lines of a text file, split the way the rest of the product splits them."""
    return split_lines(path.read_text(encoding="utf-8", errors="replace"))


def sorted_set(items: list[GroundTruthItem]) -> GroundTruthSet:
    """A set in the canonical ``(path, start_line, id)`` order."""
    return GroundTruthSet(
        sorted(items, key=lambda i: (str(i.path), i.region.start_line if i.region else 0, i.id))
    )


def per_file_targets(
    adapter_id: str, root: CorpusRoot, truth: GroundTruthSet
) -> Iterator[EvalTarget]:
    """One target per labelled file, for corpora whose unit is a file."""
    for path, items in sorted(truth.by_path.items()):
        yield EvalTarget(
            id=f"{adapter_id}:{path}", root=root.path, paths=(path,),
            pair_id=items[0].pair_id, expected=tuple(i.id for i in items),
        )  # fmt: skip


def function_file(root: CorpusRoot, pair_id: str, side: str, code: str, suffix: str) -> str:
    """Write one function body under ``<meta>/functions/`` and return its path relative to meta.

    Function-level corpora store bodies, not files; the scanners need files. The file name is
    derived from the pair id, so a re-run rewrites the same file.
    """
    safe = hashlib.sha256(pair_id.encode()).hexdigest()[:16]
    rel = f"functions/{safe}/{side}{suffix}"
    path = root.meta / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file() or path.read_text(encoding="utf-8") != code:
        path.write_text(code, encoding="utf-8")
    return rel


def paired_targets(adapter_id: str, root: Path, truth: GroundTruthSet) -> Iterator[EvalTarget]:
    """One target per side of every pair (and per unpaired file), rooted at ``root``."""
    for path, items in sorted(truth.by_path.items()):
        yield EvalTarget(
            id=f"{adapter_id}:{path}", root=root, paths=(path,), pair_id=items[0].pair_id,
            expected=tuple(i.id for i in items),
        )  # fmt: skip


def adapter_for(adapter: str) -> GroundTruthAdapter:
    """The adapter registered under ``adapter`` (the ``DatasetSpec.adapter`` field).

    Raises:
        DatasetError: no such adapter.
    """
    module = ADAPTER_MODULES.get(adapter)
    if module is None:
        raise DatasetError(f"no ground-truth adapter named {adapter!r}")
    loaded = import_module(f"codekavach.eval.datasets.adapters.{module}")
    instance: GroundTruthAdapter = loaded.ADAPTER
    return instance
