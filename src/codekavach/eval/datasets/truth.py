"""``load_ground_truth(dataset_id)``: a registered corpus's normalised ground truth.

Owning epic: E36.

Materialises the corpus (``cache.ensure``), parses it with the adapter its registry entry names,
and caches the result as ``ground-truth.jsonl`` beside the corpus. A corpus without vulnerability
ground truth (the domain-labelled applications) yields an empty set; an access-controlled one is
refused by ``ensure``.
"""

from collections.abc import Callable
from pathlib import Path

from codekavach.config.models.root import Settings
from codekavach.eval.datasets.adapters.base import ADAPTER_MODULES, adapter_for
from codekavach.eval.datasets.cache import CorpusRoot, ensure, load_truth
from codekavach.eval.datasets.registry import DATASETS, DatasetSpec, UnknownDatasetError
from codekavach.eval.groundtruth import GroundTruthSet


def parser_for(spec: DatasetSpec) -> Callable[[CorpusRoot], GroundTruthSet] | None:
    """The adapter's ``load`` for ``spec``, tagged with its name for the cache stamp."""
    if spec.adapter not in ADAPTER_MODULES or not spec.has_vulnerability_truth:
        return None
    adapter = adapter_for(spec.adapter)

    def parse(root: CorpusRoot) -> GroundTruthSet:
        return adapter.load(root)

    parse.adapter_name = spec.adapter  # type: ignore[attr-defined]
    return parse


def load_ground_truth(
    dataset_id: str, *, settings: Settings | None = None, repo_root: Path | None = None
) -> GroundTruthSet:
    """The normalised ground truth of the registered corpus ``dataset_id``.

    Raises:
        UnknownDatasetError: no such dataset.
        CorpusError: the corpus is refused, missing or fails its checksum.
    """
    spec = DATASETS.get(dataset_id)
    if spec is None:
        raise UnknownDatasetError(f"unknown dataset {dataset_id!r}")
    if not spec.has_vulnerability_truth:
        return GroundTruthSet(())
    root = ensure(spec, settings=settings or Settings(), repo_root=repo_root)
    return load_truth(root, parse=parser_for(spec))
