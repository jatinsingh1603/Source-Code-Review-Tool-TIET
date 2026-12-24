"""LLM-Redactor WL4: code samples in which every name that must not leave is marked (#281).

Owning epic: E37.

The corpus is one file, ``annotations.jsonl``. Each line holds a sample: ``id``, ``text`` and
``annotations``, a list of ``{start, end, kind, text}``. The marks cover project, organisation and
person names, hosts, databases, tables, internal functions, keys, addresses and email addresses. It
holds no vulnerability, so ``load`` gives an empty ground truth; ``samples`` is what
``codekavach.eval.redaction`` reads.

A sample has no file name and the product decides by the file name how to read a file, so
``file_name`` gives each one the name it would have in a repository. Only the form of the text
decides, never a mark.
"""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from codekavach.eval.datasets.adapters.base import EvalTarget
from codekavach.eval.datasets.cache import CorpusRoot
from codekavach.eval.datasets.layouts import DatasetError
from codekavach.eval.groundtruth import GroundTruthSet

ANNOTATIONS: Final = "annotations.jsonl"
_FORMS: Final = (
    # The first form that matches names the file; the order goes from the strictest to the loosest.
    (re.compile(r"^package \w+[ \t]*$", re.MULTILINE), "{}.go"),
    (re.compile(r"^FROM \S+", re.MULTILINE), "{}/Dockerfile"),
    (re.compile(r"^(?:type|input|enum|interface) \w+(?: implements \w+)? \{", re.MULTILINE),
     "{}.graphql"),
    (re.compile(r"^(?:CREATE|ALTER|INSERT|UPDATE|SELECT|DROP|DELETE)\b", re.MULTILINE), "{}.sql"),
    (re.compile(r"^(?:async )?def \w+|^(?:from \S+ )?import \w+|^class \w+", re.MULTILINE),
     "{}.py"),
    (re.compile(r"^\[?\d{4}-\d\d-\d\d[ T]\d\d:"), "{}.log"),
    (re.compile(r"^# \S"), "{}.md"),
)  # fmt: skip


@dataclass(frozen=True, repr=False)
class Mark:
    """One marked value and what it is."""

    kind: str
    text: str


@dataclass(frozen=True, repr=False)
class Sample:
    """One snippet with its marks. The text is not shown in a ``repr``."""

    id: str
    text: str
    marks: tuple[Mark, ...]

    def __repr__(self) -> str:
        return f"Sample({self.id}, {len(self.marks)} marks)"

    @property
    def file_name(self) -> str:
        """The name the snippet is scanned under; ``.txt`` when its form is not recognised."""
        form = next((name for pattern, name in _FORMS if pattern.search(self.text)), "{}.txt")
        return form.format(self.id)


def _sample(row: dict[str, object]) -> Sample:
    name, text, marks = row["id"], row["text"], row["annotations"]
    if not (isinstance(name, str) and re.fullmatch(r"\w{1,64}", name)):
        raise ValueError("an id is not a plain word")
    if not isinstance(text, str) or not isinstance(marks, list):
        raise ValueError("a text or its annotations have another form")
    found = []
    for mark in marks:
        value = str(mark["text"])
        if not value or text[int(mark["start"]) : int(mark["end"])] != value:
            raise ValueError("a mark does not stand where it says")
        found.append(Mark(str(mark["kind"]), value))
    return Sample(name, text, tuple(found))


class LlmRedactorAdapter:
    """The WL4 workload of the LLM-Redactor leak benchmark."""

    dataset_id = "llm-redactor-wl4"

    def samples(self, root: CorpusRoot) -> list[Sample]:
        """Every sample, in the order of the file.

        Raises:
            DatasetError: the file is missing, empty or malformed. The message quotes no sample.
        """
        path = root.path / ANNOTATIONS
        found: list[Sample] = []
        try:
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if line.strip():
                    try:
                        found.append(_sample(json.loads(line)))
                    except (ValueError, KeyError, TypeError) as error:
                        raise DatasetError(
                            f"{ANNOTATIONS}:{number} has not the form of the benchmark"
                        ) from error
        except (OSError, UnicodeError):
            raise DatasetError(f"{ANNOTATIONS} of {root.dataset_id} cannot be read") from None
        if not found or len({sample.id for sample in found}) != len(found):
            raise DatasetError(f"{ANNOTATIONS} holds no sample, or one id twice")
        return found

    def load(self, root: CorpusRoot) -> GroundTruthSet:
        """No vulnerability is labelled in this corpus; the samples are read to check their form."""
        self.samples(root)
        return GroundTruthSet(())

    def iter_targets(self, root: CorpusRoot) -> Iterator[EvalTarget]:
        """Nothing for the detection runner: there is no flaw to find."""
        del root
        return iter(())


ADAPTER: Final = LlmRedactorAdapter()
