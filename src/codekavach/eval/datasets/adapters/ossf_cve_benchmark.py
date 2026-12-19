"""OpenSSF CVE Benchmark: real JavaScript and TypeScript CVEs, each a pre-patch and post-patch pair.

Owning epic: E36.

Each ``CVEs/<CVE>.json`` names the repository, the ``prePatch`` and ``postPatch`` commits, the CWEs
and, under ``prePatch.weaknesses``, the ``location`` (``file``, ``line``) of each weakness. The
revisions are expected checked out at ``checkouts/<CVE>/pre`` and ``checkouts/<CVE>/post`` (the
benchmark's own checkout step; this module never clones). Every weakness gives a ``vulnerable``
item in the pre-patch revision and a ``safe`` item at the same file in the post-patch revision,
sharing a ``pair_id``. TypeScript files are labelled TypeScript, never folded into JavaScript.
"""

import json
from collections.abc import Iterator
from typing import Any, Final, Literal

from codekavach.eval.datasets.adapters.base import (
    EvalTarget,
    item_id,
    language_of,
    point,
    sorted_set,
)
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet


def _cwe(record: dict[str, Any]) -> int | None:
    for value in record.get("CWEs") or record.get("cwes") or ():
        digits = str(value).upper().removeprefix("CWE-")
        if digits.isdigit():
            return int(digits)
    return None


class OssfCveBenchmarkAdapter:
    """The OpenSSF CVE Benchmark."""

    dataset_id = "ossf-cve-benchmark"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """A vulnerable and a safe item per weakness.

        Raises:
            DatasetError: no ``CVEs/*.json`` record.
        """
        records = sorted((root.path / "CVEs").glob("*.json"))
        if not records:
            raise DatasetError(f"no CVEs/*.json under {root.path}")
        items = []
        for record_path in records:
            record = json.loads(record_path.read_text(encoding="utf-8"))
            cve = str(record.get("CVE") or record_path.stem)
            cwe = _cwe(record)
            for weakness in (record.get("prePatch") or {}).get("weaknesses") or ():
                location = weakness.get("location") or {}
                file, line = str(location.get("file", "")), int(location.get("line") or 0)
                if not file:
                    continue
                pair = f"{cve}:{file}:{line}"
                sides: tuple[tuple[str, Literal["vulnerable", "safe"]], ...] = (
                    ("pre", "vulnerable"),
                    ("post", "safe"),
                )
                for side, label in sides:
                    rel = f"checkouts/{cve}/{side}/{file}"
                    region = point(line) if side == "pre" else None
                    items.append(
                        GroundTruthItem(
                            id=item_id(root.dataset_id, rel, region, pair), dataset=root.dataset_id,
                            path=rel, region=region, cwe=cwe, label=label, pair_id=pair,
                            language=language_of(file), metadata={"cve": cve, "revision": side},
                        )
                    )  # fmt: skip
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per revision of every CVE."""
        by_revision: dict[str, list[GroundTruthItem]] = {}
        for item in self.load(root).items:
            revision = "/".join(str(item.path).split("/")[:3])
            by_revision.setdefault(revision, []).append(item)
        for revision, items in sorted(by_revision.items()):
            yield EvalTarget(
                id=f"{self.dataset_id}:{revision}", root=root.path / revision,
                paths=tuple(sorted({str(i.path) for i in items})), pair_id=items[0].pair_id,
                expected=tuple(i.id for i in items),
            )  # fmt: skip


ADAPTER: Final = OssfCveBenchmarkAdapter()
