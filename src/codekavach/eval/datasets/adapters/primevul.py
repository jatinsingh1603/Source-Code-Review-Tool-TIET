"""PrimeVul: function-level pairs with de-duplicated, commit-verified labels.

Owning epic: E36.

Reads the paired JSONL files (``*paired*.jsonl``, else every ``*.jsonl``). Each row carries
``project``, ``commit_id``, ``target`` (1 vulnerable, 0 patched), ``func``, ``cwe`` (a list),
``cve`` and ``file_name``; the vulnerable and patched halves of a pair share ``commit_id`` and
``func_hash`` is the body's hash. The pair id is the commit plus the function's file. Bodies are
written under ``<meta>/functions/`` so the scanners have files.
"""

import json
from collections.abc import Iterator
from typing import Any, Final

from codekavach.eval.datasets.adapters.base import (
    EvalTarget,
    function_file,
    item_id,
    language_of,
    paired_targets,
    sorted_set,
)
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet


def _cwe(row: dict[str, Any]) -> int | None:
    values = row.get("cwe") or []
    for value in values if isinstance(values, list) else [values]:
        digits = str(value).upper().removeprefix("CWE-")
        if digits.isdigit():
            return int(digits)
    return None


class PrimeVulAdapter:
    """PrimeVul."""

    dataset_id = "primevul"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """One item per function row.

        Raises:
            DatasetError: no JSONL file.
        """
        files = sorted(root.path.rglob("*paired*.jsonl")) or sorted(root.path.rglob("*.jsonl"))
        if not files:
            raise DatasetError(f"no PrimeVul *.jsonl under {root.path}")
        items = []
        for file in files:
            with file.open(encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    name = str(row.get("file_name") or "function.c")
                    pair = f"{row.get('project', '')}:{row.get('commit_id', '')}:{name}"
                    vulnerable = int(row.get("target") or 0) == 1
                    side = "before" if vulnerable else "after"
                    suffix = "." + name.rsplit(".", 1)[-1] if "." in name else ".c"
                    rel = function_file(root, f"{pair}:{row.get('func_hash', '')}", side,
                                        str(row.get("func") or ""), suffix)  # fmt: skip
                    items.append(
                        GroundTruthItem(
                            id=item_id(root.dataset_id, rel, None, pair), dataset=root.dataset_id,
                            path=rel, cwe=_cwe(row), label="vulnerable" if vulnerable else "safe",
                            pair_id=pair, language=language_of(name),
                            metadata={"project": str(row.get("project", ""))[:100],
                                      "cve": str(row.get("cve", ""))[:40]},
                        )
                    )  # fmt: skip
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per function body, rooted at the metadata directory."""
        return paired_targets(self.dataset_id, root.meta, self.load(root))


ADAPTER: Final = PrimeVulAdapter()
