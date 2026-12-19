"""Juliet (Java, C and C++, C#): the answer is encoded in names and in flaw comments.

Owning epic: E36.

A test-case file is named ``CWE<n>_<description>__<variant>_<nn>[<letter>].<ext>``, so the CWE
comes from the name. A file that only holds ``good`` code is labelled ``safe``. In a file with a
``bad`` function the sink is the first code line after a ``POTENTIAL FLAW`` comment, which the suite
places immediately above each flawed statement; that line is the item's point region, and a file
without such a comment is labelled at file level.
"""

import re
from collections.abc import Iterator
from typing import Final

from codekavach.eval.datasets.adapters.base import (
    EvalTarget,
    item_id,
    language_of,
    per_file_targets,
    point,
    read_lines,
    sorted_set,
)
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import SOURCE_SUFFIXES
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet

_NAME: Final = re.compile(r"^CWE(\d+)_")
_FLAW: Final = re.compile(r"POTENTIAL FLAW")
_COMMENT_ONLY: Final = re.compile(r"^\s*(//|/\*|\*|\*/|#)|^\s*$")


def sink_line(lines: list[str]) -> int:
    """The first code line after the first ``POTENTIAL FLAW`` comment, or 0."""
    for index, line in enumerate(lines):
        if _FLAW.search(line):
            for offset, following in enumerate(lines[index + 1 :], start=index + 2):
                if not _COMMENT_ONLY.match(following):
                    return offset
    return 0


class JulietAdapter:
    """The Juliet test suites."""

    dataset_id = "juliet"

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """One item per test-case source file."""
        items = []
        for path in sorted(root.path.rglob("CWE*")):
            match = _NAME.match(path.name)
            if not match or not path.is_file() or path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            rel = path.relative_to(root.path).as_posix()
            stem = path.stem.lower()
            safe = "good" in stem and "bad" not in stem
            region = None if safe else point(sink_line(read_lines(path)))
            items.append(
                GroundTruthItem(
                    id=item_id(root.dataset_id, rel, region), dataset=root.dataset_id, path=rel,
                    region=region, cwe=int(match.group(1)), label="safe" if safe else "vulnerable",
                    language=language_of(rel), metadata={"case": path.stem},
                )
            )  # fmt: skip
        return sorted_set(items)

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """One target per test-case file."""
        return per_file_targets(self.dataset_id, root, self.load(root))


ADAPTER: Final = JulietAdapter()
