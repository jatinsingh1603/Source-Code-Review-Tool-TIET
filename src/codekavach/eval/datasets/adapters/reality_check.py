"""reality-check: real projects whose ground truth is the corpus's own ``truth.sarif``.

Owning epic: E36.

Every ``truth.sarif`` labels the project directory it sits in. Each SARIF result is one
``vulnerable`` item: the path is the result's artifact URI under that directory, the region its
``startLine`` to ``endLine``, and the CWE comes from ``properties.cwe``, a ``CWE-<n>`` rule id or a
``CWE-<n>`` tag of the rule.
"""

import json
import re
from collections.abc import Iterator
from typing import Any, Final

from codekavach.core.models.location import CodeRegion
from codekavach.eval.datasets.adapters.base import EvalTarget, item_id, language_of, sorted_set
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet

TRUTH: Final = "truth.sarif"
_CWE: Final = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def _cwe(result: dict[str, Any], rules: dict[str, dict[str, Any]]) -> int | None:
    properties = result.get("properties") or {}
    candidates = [str(properties.get("cwe", "")), str(result.get("ruleId", ""))]
    rule = rules.get(str(result.get("ruleId", ""))) or {}
    candidates += [str(t) for t in (rule.get("properties") or {}).get("tags") or ()]
    for text in candidates:
        if text.isdigit():
            return int(text)
        found = _CWE.search(text)
        if found:
            return int(found.group(1))
    return None


class RealityCheckAdapter:
    """reality-check."""

    dataset_id = "reality-check"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """One item per SARIF result of every ``truth.sarif``.

        Raises:
            DatasetError: no ``truth.sarif``.
        """
        files = sorted(root.path.rglob(TRUTH))
        if not files:
            raise DatasetError(f"no {TRUTH} under {root.path}")
        items = []
        for sarif in files:
            project = sarif.parent.relative_to(root.path).as_posix()
            log = json.loads(sarif.read_text(encoding="utf-8"))
            for run in log.get("runs") or ():
                driver = (run.get("tool") or {}).get("driver") or {}
                rules = {str(r.get("id")): r for r in driver.get("rules") or ()}
                for result in run.get("results") or ():
                    for location in (result.get("locations") or ())[:1]:
                        physical = location.get("physicalLocation") or {}
                        uri = str((physical.get("artifactLocation") or {}).get("uri", ""))
                        if not uri:
                            continue
                        span = physical.get("region") or {}
                        start = int(span.get("startLine") or 0)
                        end = int(span.get("endLine") or start)
                        region = CodeRegion(start_line=start, end_line=end) if start else None
                        rel = f"{project}/{uri}" if project != "." else uri
                        items.append(
                            GroundTruthItem(
                                id=item_id(root.dataset_id, rel, region), dataset=root.dataset_id,
                                path=rel, region=region, cwe=_cwe(result, rules),
                                label="vulnerable", language=language_of(uri),
                                metadata={"project": project},
                            )
                        )  # fmt: skip
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per project."""
        by_project: dict[str, list[GroundTruthItem]] = {}
        for item in self.load(root).items:
            by_project.setdefault(item.metadata["project"], []).append(item)
        for project, items in sorted(by_project.items()):
            yield EvalTarget(
                id=f"{self.dataset_id}:{project}", root=root.path / project,
                paths=tuple(sorted({str(i.path) for i in items})),
                expected=tuple(i.id for i in items),
            )  # fmt: skip


ADAPTER: Final = RealityCheckAdapter()
