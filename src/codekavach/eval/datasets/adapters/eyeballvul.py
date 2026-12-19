"""eyeballvul: real vulnerabilities by repository revision, chosen after a model's cutoff.

Owning epic: E36.

Reads ``data/revisions/*.json`` (``repo_url``, ``commit``, ``date``, ``vuln_ids``) and
``data/vulns/*.json`` (``id``, ``published``, ``database_specific.cwe_ids``). The revisions are
expected checked out at ``checkouts/<revision file stem>``. The corpus gives no line locations, so
each vulnerability is a revision-level ``vulnerable`` item (its path is the checkout directory);
``collected`` is the publication date. ``EyeballvulAdapter(cutoff=...)`` keeps only
vulnerabilities published on or after a stated model training cutoff, which is what makes the
corpus contamination-resistant.
"""

import json
from collections.abc import Iterator
from datetime import date
from pathlib import Path
from typing import Any, Final

from codekavach.core.models import Language
from codekavach.eval.datasets.adapters.base import EvalTarget, item_id, sorted_set
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet


def _date(value: object) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _cwe(vuln: dict[str, Any]) -> int | None:
    for value in (vuln.get("database_specific") or {}).get("cwe_ids") or ():
        digits = str(value).upper().removeprefix("CWE-")
        if digits.isdigit():
            return int(digits)
    return None


class EyeballvulAdapter:
    """eyeballvul."""

    dataset_id = "eyeballvul"

    def __init__(self, cutoff: date | None = None) -> None:
        self.cutoff = cutoff

    def _vulns(self, root: Path) -> dict[str, dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        for path in sorted((root / "data" / "vulns").glob("*.json")):
            vuln = json.loads(path.read_text(encoding="utf-8"))
            found[str(vuln.get("id") or path.stem)] = vuln
        return found

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """One revision-level item per vulnerability published on or after the cutoff.

        Raises:
            DatasetError: no revision file.
        """
        revisions = sorted((root.path / "data" / "revisions").glob("*.json"))
        if not revisions:
            raise DatasetError(f"no data/revisions/*.json under {root.path}")
        vulns = self._vulns(root.path)
        items = []
        for revision_file in revisions:
            revision = json.loads(revision_file.read_text(encoding="utf-8"))
            rel = f"checkouts/{revision_file.stem}"
            for vuln_id in revision.get("vuln_ids") or ():
                vuln = vulns.get(str(vuln_id), {})
                published = _date(vuln.get("published"))
                if self.cutoff and (published is None or published < self.cutoff):
                    continue
                items.append(
                    GroundTruthItem(
                        id=item_id(root.dataset_id, rel, None, str(vuln_id)),
                        dataset=root.dataset_id, path=rel, cwe=_cwe(vuln), label="vulnerable",
                        pair_id=None, language=Language.UNKNOWN, collected=published,
                        metadata={"vuln": str(vuln_id)[:60],
                                  "commit": str(revision.get("commit", ""))[:40]},
                    )
                )  # fmt: skip
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per revision with at least one kept vulnerability."""
        for path, items in sorted(self.load(root).by_path.items()):
            yield EvalTarget(
                id=f"{self.dataset_id}:{path}", root=root.path / path, paths=(path,),
                expected=tuple(i.id for i in items),
            )  # fmt: skip


ADAPTER: Final = EyeballvulAdapter()
