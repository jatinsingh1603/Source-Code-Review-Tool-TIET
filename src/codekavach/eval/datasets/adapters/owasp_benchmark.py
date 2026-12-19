"""OWASP Benchmark (Java and Python): one file per test case, labelled by its results table.

Owning epic: E36.

The shipped ``expectedresults-*.csv`` has one row per test case: name, category, real
vulnerability (``true`` or ``false``), CWE. A target is the test-case file; the label is per file,
so items carry no region.
"""

import csv
from collections.abc import Iterator
from pathlib import Path
from typing import Final

from codekavach.eval.datasets.adapters.base import (
    EvalTarget,
    item_id,
    language_of,
    per_file_targets,
    sorted_set,
)
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import SOURCE_SUFFIXES, DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet


class OwaspBenchmarkAdapter:
    """Both language editions of the OWASP Benchmark."""

    dataset_id = "owasp-benchmark"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """One item per test case present in the corpus.

        Raises:
            DatasetError: no expected-results table, or it names no file present.
        """
        tables = sorted(root.path.glob("expectedresults-*.csv"))
        if not tables:
            raise DatasetError(f"no expectedresults-*.csv under {root.path}")
        sources: dict[str, Path] = {}
        for path in sorted(root.path.rglob("BenchmarkTest*")):
            if path.is_file() and path.suffix.lower() in SOURCE_SUFFIXES:
                sources.setdefault(path.stem, path)
        items = []
        with tables[0].open(encoding="utf-8") as handle:
            for row in csv.reader(handle):
                if len(row) < 4 or row[0].lstrip().startswith("#"):
                    continue
                name, category, real, cwe = (c.strip() for c in row[:4])
                source = sources.get(name)
                if source is None or not cwe.isdigit():
                    continue
                rel = source.relative_to(root.path).as_posix()
                items.append(
                    GroundTruthItem(
                        id=item_id(root.dataset_id, rel, None, name), dataset=root.dataset_id,
                        path=rel, cwe=int(cwe),
                        label="vulnerable" if real.lower() == "true" else "safe",
                        language=language_of(rel), metadata={"case": name, "category": category},
                    )
                )  # fmt: skip
        if not items:
            raise DatasetError(f"{tables[0].name} names no test case present under {root.path}")
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per test case."""
        return per_file_targets(self.dataset_id, root, self.load(root))


ADAPTER: Final = OwaspBenchmarkAdapter()
