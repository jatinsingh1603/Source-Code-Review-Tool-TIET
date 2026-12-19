"""CWE-Bench-Java: project-level, one CVE and its patched revision per project.

Owning epic: E36.

Reads ``data/fix_info.csv``, one row per fixed method, with the columns ``project_slug``,
``cve`` (or ``cve_id``), ``cwe`` (or ``cwe_id``), ``file``, ``method_start`` and ``method_end``.
The vulnerable revisions are expected checked out at ``project-sources/<project_slug>`` (the
benchmark's own fetch script; this module never clones). Each row gives one ``vulnerable`` item
whose region is the method; a target is one project.
"""

import csv
from collections.abc import Iterator
from typing import Final

from codekavach.core.models.location import CodeRegion
from codekavach.eval.datasets.adapters.base import EvalTarget, item_id, language_of, sorted_set
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet

FIX_INFO: Final = "data/fix_info.csv"


def _int(value: str | None) -> int:
    return int(value) if value and value.strip().isdigit() else 0


class CweBenchJavaAdapter:
    """CWE-Bench-Java."""

    dataset_id = "cwe-bench-java"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """One item per fixed method.

        Raises:
            DatasetError: ``data/fix_info.csv`` is missing.
        """
        table = root.path / FIX_INFO
        if not table.is_file():
            raise DatasetError(f"{FIX_INFO} not found under {root.path}")
        items = []
        with table.open(encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                slug = (row.get("project_slug") or "").strip()
                file = (row.get("file") or "").strip()
                if not slug or not file:
                    continue
                cve = (row.get("cve") or row.get("cve_id") or "").strip()
                cwe_text = (row.get("cwe") or row.get("cwe_id") or "").upper().removeprefix("CWE-")
                start, end = _int(row.get("method_start")), _int(row.get("method_end"))
                region = CodeRegion(start_line=start, end_line=max(end, start)) if start else None
                rel = f"project-sources/{slug}/{file}"
                items.append(
                    GroundTruthItem(
                        id=item_id(root.dataset_id, rel, region, cve), dataset=root.dataset_id,
                        path=rel, region=region,
                        cwe=int(cwe_text) if cwe_text.isdigit() else None, label="vulnerable",
                        pair_id=f"{slug}:{cve}", language=language_of(file),
                        metadata={"project": slug, "cve": cve},
                    )
                )  # fmt: skip
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per project."""
        by_project: dict[str, list[GroundTruthItem]] = {}
        for item in self.load(root).items:
            by_project.setdefault(item.metadata["project"], []).append(item)
        for slug, items in sorted(by_project.items()):
            yield EvalTarget(
                id=f"{self.dataset_id}:{slug}", root=root.path / "project-sources" / slug,
                paths=tuple(sorted({str(i.path) for i in items})), pair_id=items[0].pair_id,
                expected=tuple(i.id for i in items),
            )  # fmt: skip


ADAPTER: Final = CweBenchJavaAdapter()
