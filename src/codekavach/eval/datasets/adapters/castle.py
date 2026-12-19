"""CASTLE: small C programs, each opening with a JSON comment that states its label.

Owning epic: E36.

Every test program begins with a block comment holding a JSON object with ``CWE`` (or ``cwe``),
``vulnerable`` (a boolean) and, for a vulnerable program, ``line``: the flawed line. A vulnerable
program gives a ``vulnerable`` item at that line; a safe one a file-level ``safe`` item. A target
is one program.
"""

import json
import re
from collections.abc import Iterator
from typing import Final

from codekavach.eval.datasets.adapters.base import (
    EvalTarget,
    item_id,
    language_of,
    per_file_targets,
    point,
    sorted_set,
)
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet

_HEADER: Final = re.compile(r"\A\s*/\*\s*(\{.*?\})\s*\*/", re.DOTALL)


class CastleAdapter:
    """CASTLE."""

    dataset_id = "castle"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """One item per program with a label header.

        Raises:
            DatasetError: no program carries a header.
        """
        items = []
        for path in sorted(root.path.rglob("*.c")):
            header = _HEADER.match(path.read_text(encoding="utf-8", errors="replace"))
            if header is None:
                continue
            try:
                label = {k.lower(): v for k, v in json.loads(header.group(1)).items()}
            except ValueError:
                continue
            rel = path.relative_to(root.path).as_posix()
            vulnerable = bool(label.get("vulnerable"))
            region = point(int(label.get("line") or 0)) if vulnerable else None
            cwe = str(label.get("cwe", ""))
            items.append(
                GroundTruthItem(
                    id=item_id(root.dataset_id, rel, region), dataset=root.dataset_id, path=rel,
                    region=region, cwe=int(cwe) if cwe.isdigit() else None,
                    label="vulnerable" if vulnerable else "safe", language=language_of(rel),
                    metadata={"program": path.stem},
                )
            )  # fmt: skip
        if not items:
            raise DatasetError(f"no CASTLE program with a label header under {root.path}")
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per program."""
        return per_file_targets(self.dataset_id, root, self.load(root))


ADAPTER: Final = CastleAdapter()
