"""CVEfixes: function-level vulnerable and fixed pairs mined from fixing commits.

Owning epic: E36.

Reads the published SQLite database (``CVEfixes.db``): ``method_change`` rows (``name``,
``before_change``, ``code``, ``start_line``, ``end_line``) joined to ``file_change`` (``filename``),
``commits`` (``repo_url``, ``committer_date``), ``fixes`` (``cve_id``) and ``cwe_classification``
(``cwe_id``). The method before the fix is ``vulnerable`` and after it ``safe``, under one
``pair_id``. Bodies are written under ``<meta>/functions/`` so the scanners have files; each
item's ``collected`` date is its commit date, which drives the temporal split.
"""

import hashlib
import sqlite3
from collections.abc import Iterator
from datetime import date
from typing import Final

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

DATABASE: Final = "CVEfixes.db"
_QUERY: Final = """
SELECT f.cve_id, cc.cwe_id, c.repo_url, c.committer_date, fc.filename, m.name,
       m.before_change, m.code
FROM method_change m
JOIN file_change fc ON fc.file_change_id = m.file_change_id
JOIN commits c ON c.hash = fc.hash
JOIN fixes f ON f.hash = c.hash
LEFT JOIN cwe_classification cc ON cc.cve_id = f.cve_id
ORDER BY f.cve_id, c.hash, fc.filename, m.name, m.before_change
"""


def _cwe(value: object) -> int | None:
    digits = str(value or "").upper().removeprefix("CWE-")
    return int(digits) if digits.isdigit() else None


def _date(value: object) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


class CveFixesAdapter:
    """The CVEfixes database."""

    dataset_id = "cvefixes"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """A vulnerable and a safe item per changed method.

        Raises:
            DatasetError: the database is missing or has another schema.
        """
        database = next(iter(sorted(root.path.rglob(DATABASE))), None)
        if database is None:
            raise DatasetError(f"{DATABASE} not found under {root.path}")
        try:
            connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
            try:
                rows = connection.execute(_QUERY).fetchall()
            finally:
                connection.close()
        except sqlite3.Error as error:
            raise DatasetError(f"{DATABASE}: {error}") from None
        items: dict[str, GroundTruthItem] = {}
        for cve, cwe, repo, when, filename, method, before, code in rows:
            pair = f"{cve}:{repo}:{filename}:{method}"
            side = "before" if str(before).lower() in ("true", "1") else "after"
            suffix = "." + str(filename).rsplit(".", 1)[-1] if "." in str(filename) else ".txt"
            rel = function_file(root, pair, side, str(code or ""), suffix)
            key = hashlib.sha256(f"{pair}:{side}".encode()).hexdigest()
            items.setdefault(
                key,
                GroundTruthItem(
                    id=item_id(root.dataset_id, rel, None, pair), dataset=root.dataset_id, path=rel,
                    cwe=_cwe(cwe), label="vulnerable" if side == "before" else "safe",
                    pair_id=pair, language=language_of(str(filename)), collected=_date(when),
                    metadata={"cve": str(cve), "method": str(method)[:200]},
                ),
            )  # fmt: skip
        return sorted_set(list(items.values()))

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per function body, rooted at the metadata directory."""
        return paired_targets(self.dataset_id, root.meta, self.load(root))


ADAPTER: Final = CveFixesAdapter()
