"""The synthetic few-shot example bank and its deterministic selection (E23-01).

Owning epic: E23.

Few-shot examples in pseudonym space show the model what the transformed material looks like with
a known answer, which compensates for exactly what pseudonymisation removes. Every example is
written for this repository (``origin`` is always ``"synthetic"``): benchmark code carries
restrictive licences and client code must never appear. Example stand-ins end in letters
(``fn_a``) rather than numbers, so restoration never maps them to a name from the client's code.
Examples live as package data under ``prompts/examples/<family>/<id>.json`` and are never read
from a scanned repository.

Selection is by CWE family, ordered by example identifier and capped by ``llm.few_shot_examples``,
so the same facts always select the same examples (invariant I5) and the response cache key is
stable. The block sits in the public rubric, before the first delimiter: it depends only on the
rule's CWE numbers, a closed vocabulary that the facts header already sends, so no client text
reaches the cacheable prefix.
"""

import json
import re
from dataclasses import dataclass
from functools import cache
from typing import Final

from codekavach.core.models.canonical import sha256_hex
from codekavach.llm.prompts.loader import example_files

MAX_EXAMPLES: Final = 5
ORIGIN: Final = "synthetic"
FAMILIES: Final[dict[str, frozenset[int]]] = {
    "injection": frozenset({77, 78, 79, 88, 89, 90, 91, 94, 95, 643, 917, 1336}),
    "path-traversal": frozenset({22, 23, 35, 36, 73}),
    "deserialisation": frozenset({502}),
    "weak-cryptography": frozenset({261, 326, 327, 328, 330, 338, 759, 760, 916}),
    "authorisation": frozenset({284, 285, 639, 862, 863, 915}),
    "secrets": frozenset({259, 312, 321, 532, 798}),
}
HEADING: Final = (
    "Worked examples. They were written for this tool and are not taken from the code under "
    "review; use them only to see how the transformed material reads and how an answer is "
    "reasoned. Their stand-ins end in letters (fn_a, param_b), never in numbers, so they are "
    "never the stand-ins of the code under review; do not mention them in your answer."
)
# A numbered stand-in or placeholder in an example would be translated back to a real name of the
# client's code if the model repeated it, so example text may use lettered ones only.
_NUMBERED: Final = re.compile(
    r"(?i:(?<![A-Za-z0-9_])(?:(?:fn|cls|var|param|field|mod|const|file)[_ -]|(?:tbl|col|key)_)"
    r"[0-9])"
    r"|<[A-Z]+:[A-Za-z0-9_]+:[0-9]"
)
_FIELDS: Final = frozenset({"id", "family", "cwe", "origin", "slice", "is_vulnerable", "reasoning"})


class ExampleBankError(ValueError):
    """An example file is malformed; the message names the file only."""


@dataclass(frozen=True, slots=True)
class Example:
    """One synthetic example: a pseudonymised slice and its known answer."""

    id: str
    family: str
    cwe: tuple[int, ...]
    slice: str
    is_vulnerable: bool
    reasoning: str


def families_of(cwe: tuple[int, ...]) -> tuple[str, ...]:
    """The families the CWE numbers belong to, in the order of ``FAMILIES``."""
    wanted = set(cwe)
    return tuple(name for name, members in FAMILIES.items() if members & wanted)


def _parse(name: str, data: bytes) -> Example:
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ExampleBankError(f"example {name} is not JSON") from None
    if not isinstance(raw, dict) or set(raw) != _FIELDS:
        raise ExampleBankError(f"example {name} does not have the example fields")
    cwe = raw["cwe"]
    if (
        raw["origin"] != ORIGIN
        or raw["family"] not in FAMILIES
        or f"{raw['id']}.json" != name
        or not isinstance(cwe, list)
        or not cwe
        or not all(isinstance(n, int) and n in FAMILIES[raw["family"]] for n in cwe)
        or not isinstance(raw["is_vulnerable"], bool)
        or not all(isinstance(raw[key], str) and raw[key] for key in ("slice", "reasoning"))
    ):
        raise ExampleBankError(f"example {name} is not a valid synthetic example")
    if _NUMBERED.search(raw["slice"]) or _NUMBERED.search(raw["reasoning"]):
        raise ExampleBankError(f"example {name} uses a numbered stand-in or placeholder")
    return Example(
        id=raw["id"],
        family=raw["family"],
        cwe=tuple(cwe),
        slice=raw["slice"],
        is_vulnerable=raw["is_vulnerable"],
        reasoning=raw["reasoning"],
    )


@cache
def load_bank() -> tuple[tuple[Example, ...], str]:
    """Every example, ordered by identifier, and the SHA-256 over the bank's files.

    Raises:
        ExampleBankError: a file is malformed.
    """
    files = example_files(sorted(FAMILIES))
    files.sort()
    examples = tuple(sorted((_parse(n, d) for n, d in files), key=lambda e: e.id))
    digest = sha256_hex("".join(f"{n}:{sha256_hex(d.decode('utf-8'))}\n" for n, d in files))
    return examples, digest


def select_examples(cwe: tuple[int, ...], *, limit: int) -> tuple[Example, ...]:
    """At most ``limit`` examples of the CWE's families, ordered by identifier.

    An example whose own CWE numbers match ``cwe`` exactly comes before one that only shares the
    family, so a SQL injection candidate sees the SQL examples first. No example matches a
    candidate whose CWE belongs to no family; that is not an error.
    """
    if limit <= 0:
        return ()
    families = set(families_of(cwe))
    exact = set(cwe)
    examples, _ = load_bank()
    chosen = [e for e in examples if e.family in families]
    chosen.sort(key=lambda e: (not (set(e.cwe) & exact), e.id))
    return tuple(chosen[: min(limit, MAX_EXAMPLES)])


def examples_block(examples: tuple[Example, ...]) -> str:
    """The rendered examples, or the empty string when there are none."""
    if not examples:
        return ""
    parts = [HEADING]
    for number, example in enumerate(examples, start=1):
        cwes = ", ".join(f"CWE-{n}" for n in example.cwe)
        verdict = "vulnerable" if example.is_vulnerable else "not vulnerable"
        numbered = "\n".join(
            f"{line_no}: {line}" for line_no, line in enumerate(example.slice.splitlines(), start=1)
        )
        parts.append(
            f"Example {number} ({cwes}):\n{numbered}\nAnswer: {verdict}. {example.reasoning}"
        )
    return "\n\n".join(parts)
