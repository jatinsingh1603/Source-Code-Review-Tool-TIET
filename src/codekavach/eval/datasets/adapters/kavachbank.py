"""KavachBank: the in-repository fixture, one point label per planted vulnerability.

Owning epic: E36.

Reads ``ground-truth/manifest.yaml`` (owned by E13). Each ``planted_vulnerabilities[]`` entry
``{id, cwe, class, file, line, demo_1}`` becomes one ``vulnerable`` item whose region is the
manifest line. ``planted_secrets``, ``planted_pii`` and ``business_domain_dictionary`` belong to
the leakage ground truth of E37 and are ignored. A ``schema_version`` other than 1 is refused.
"""

from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import yaml

from codekavach.eval.datasets.adapters.base import EvalTarget, language_of, point, sorted_set
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet

MANIFEST: Final = Path("ground-truth") / "manifest.yaml"
_REQUIRED: Final = ("id", "cwe", "file", "line")


class KavachBankAdapter:
    """The KavachBank manifest."""

    dataset_id = "kavachbank"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """One item per planted vulnerability, with the manifest line preserved.

        Raises:
            DatasetError: the manifest is missing, has another schema version or lacks a key.
        """
        path = root.path / MANIFEST
        if not path.is_file():
            raise DatasetError(f"{MANIFEST} not found under {root.path}")
        manifest: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if manifest.get("schema_version") != 1:
            raise DatasetError(
                f"schema_version: expected 1, found {manifest.get('schema_version')!r}"
            )
        items = []
        for entry in manifest.get("planted_vulnerabilities") or ():
            missing = [k for k in _REQUIRED if k not in entry]
            if missing:
                raise DatasetError(
                    f"planted_vulnerabilities[{entry.get('id', '?')}]: no {missing[0]}"
                )
            metadata = {"class": str(entry.get("class", ""))}
            if "demo_1" in entry:
                metadata["demo_1"] = str(bool(entry["demo_1"])).lower()
            items.append(
                GroundTruthItem(
                    id=str(entry["id"]), dataset=self.dataset_id, path=str(entry["file"]),
                    region=point(int(entry["line"])), cwe=int(entry["cwe"]), label="vulnerable",
                    language=language_of(str(entry["file"])), metadata=metadata,
                )
            )  # fmt: skip
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """The whole application is one target."""
        truth = self.load(root)
        yield EvalTarget(
            id="kavachbank", root=root.path, paths=tuple(sorted(truth.by_path)),
            expected=tuple(i.id for i in truth.items),
        )  # fmt: skip


ADAPTER: Final = KavachBankAdapter()
