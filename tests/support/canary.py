"""The canary corpus of E28-02: load it, materialise it, and search artefacts for its values.

``fixtures/canary`` holds templates whose ``{{kind:subtype[:index]}}`` markers name values of
``tests/support/synthetic.py``; ``materialise`` writes the corpus with the values in place.
``load_canaries`` reads the manifest and resolves, for each canary, the forms a leak would take
(the value, each half of a split value, the encoded form of an encoded one, the long lines of a
multi-line one, the snake-case form of one written into a name). A marker may also stand in a
file's path, for the file-name placement, spelt with hyphens (``{{snake-term-domain-1}}``) since a
colon cannot stand in a Windows file name: such a canary has line 0 and ``materialise`` renames
the file. ``leaks`` and ``assert_no_canaries`` report the artefact label and the canary
id only, never a value, so a failure log can travel.
"""

import base64
import re
import shutil
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import yaml

from tests.support.synthetic import synthetic_value

CANARY_ROOT: Final = Path(__file__).resolve().parents[2] / "fixtures" / "canary"
MANIFEST: Final = "manifest.yaml"
MARKER: Final = re.compile(
    r"\{\{(?:(?P<encoding>b64|hex|split|snake):)?(?P<ref>(?P<kind>secret|pii|term):[a-z0-9_]+(?::\d+)?)\}\}"
)
PATH_MARKER: Final = re.compile(
    r"\{\{(?P<encoding>snake)-(?P<ref>(?P<kind>secret|pii|term)-[a-z0-9_]+(?:-\d+)?)\}\}"
)
ENCODED_PLACEMENTS: Final = {
    "b64": ("base64",),
    "hex": ("hex",),
    "split": ("concatenation",),
    "snake": ("identifier", "file_name"),
}
NAMED_PLACEMENTS: Final = frozenset({"identifier", "file_name"})
PATH_LINE: Final = 0
_MIN_LINE: Final = 8


@dataclass(frozen=True)
class Canary:
    """One planted value; ``forms`` stays out of ``repr`` so a failure never prints it."""

    id: str
    kind: str
    subtype: str
    value_ref: str
    file: str
    line: int
    placement: str
    l1: str | None
    forms: tuple[str, ...] = field(repr=False)


def resolve(value_ref: str) -> str:
    """The synthetic value a ``kind:subtype[:index]`` reference names."""
    kind, subtype, *index = value_ref.split(":")
    return synthetic_value(kind, subtype, int(index[0]) if index else 0)


def _split(value: str) -> tuple[str, str]:
    half = len(value) // 2
    return value[:half], value[half:]


def written(encoding: str | None, value: str) -> str:
    """How a marker with ``encoding`` writes ``value`` into a template."""
    if encoding == "b64":
        return base64.b64encode(value.encode("utf-8")).decode("ascii")
    if encoding == "hex":
        return value.encode("utf-8").hex()
    if encoding == "split":
        first, second = _split(value)
        return f'{first}" + "{second}'
    if encoding == "snake":
        return value.replace(" ", "_")
    return value


def forms_of(placement: str, value: str) -> tuple[str, ...]:
    """The texts whose presence in an artefact would mean that ``value`` leaked."""
    if placement == "base64":
        return (written("b64", value),)
    if placement == "hex":
        return (written("hex", value),)
    if placement == "concatenation":
        return _split(value)
    if placement in NAMED_PLACEMENTS:
        return tuple(dict.fromkeys((value, written("snake", value))))
    lines = [line.strip() for line in value.splitlines() if len(line.strip()) >= _MIN_LINE]
    return (value, *lines) if len(lines) > 1 else (value,)


def markers(root: Path = CANARY_ROOT) -> list[tuple[str, int, str | None, str]]:
    """Every marker of the templates as ``(file, line, encoding, value_ref)``.

    A marker in a file's path is listed with line ``PATH_LINE`` (0).
    """
    found: list[tuple[str, int, str | None, str]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name in {MANIFEST, "README.md"}:
            continue
        relative = path.relative_to(root).as_posix()
        found.extend(
            (relative, PATH_LINE, match["encoding"], match["ref"].replace("-", ":"))
            for match in PATH_MARKER.finditer(relative)
        )
        lines = path.read_text(encoding="utf-8").splitlines()
        found.extend(
            (relative, number, match["encoding"], match["ref"])
            for number, text in enumerate(lines, start=1)
            for match in MARKER.finditer(text)
        )
    return found


def materialised_path(file: str) -> str:
    """The relative path of template ``file`` once ``materialise`` has written its path markers."""
    return PATH_MARKER.sub(
        lambda m: written(m["encoding"], resolve(m["ref"].replace("-", ":"))), file
    )


def materialised_line(file: str, line: int, root: Path = CANARY_ROOT) -> int:
    """The line of the materialised ``file`` on which template ``line`` starts.

    A multi-line value (a PEM block) written by a marker pushes every later line down, so a
    manifest line, which counts template lines, needs this shift before it is compared with a
    line of the materialised corpus.
    """
    if line == PATH_LINE:
        return PATH_LINE
    template = (root / file).read_text(encoding="utf-8").splitlines()
    shift = sum(
        written(match["encoding"], resolve(match["ref"])).count("\n")
        for text in template[: line - 1]
        for match in MARKER.finditer(text)
    )
    return line + shift


def manifest_entries(root: Path = CANARY_ROOT) -> list[dict[str, Any]]:
    document = yaml.safe_load((root / MANIFEST).read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    entries: list[dict[str, Any]] = document["canaries"]
    return entries


def load_canaries(root: Path = CANARY_ROOT) -> tuple[Canary, ...]:
    """The manifest's canaries with the forms of their values resolved."""
    return tuple(
        Canary(
            id=entry["id"],
            kind=entry["kind"],
            subtype=entry["subtype"],
            value_ref=entry["value_ref"],
            file=entry["file"],
            line=entry["line"],
            placement=entry["placement"],
            l1=entry.get("l1"),
            forms=forms_of(entry["placement"], resolve(entry["value_ref"])),
        )
        for entry in manifest_entries(root)
    )


def materialise(into: Path, root: Path = CANARY_ROOT) -> Path:
    """Copy the corpus to ``into`` (a new git work tree) with every marker replaced."""
    target = into / "canary"
    shutil.copytree(root, target, ignore=shutil.ignore_patterns(MANIFEST, "README.md"))
    (target / ".git").mkdir()
    for path in sorted(target.rglob("*")):
        if path.is_file() and not path.is_relative_to(target / ".git"):
            text = path.read_text(encoding="utf-8")
            path.write_text(
                MARKER.sub(lambda m: written(m["encoding"], resolve(m["ref"])), text),
                encoding="utf-8",
            )
            relative = path.relative_to(target).as_posix()
            if PATH_MARKER.search(relative):
                path.rename(target / materialised_path(relative))
    return target


def leaks(
    artefacts: Mapping[str, str], canaries: Iterable[Canary], *, min_len: int = 4
) -> list[tuple[str, str]]:
    """``(artefact label, canary id)`` for each canary with a form inside an artefact.

    The match is a case-folded substring search: a value inside a longer token still leaked.
    """
    folded = {label: text.casefold() for label, text in artefacts.items()}
    found: list[tuple[str, str]] = []
    for canary in canaries:
        forms = [form.casefold() for form in canary.forms if len(form) >= min_len]
        for label, text in folded.items():
            if any(form in text for form in forms):
                found.append((label, canary.id))
    return found


def assert_no_canaries(
    artefacts: Mapping[str, str], canaries: Sequence[Canary], *, min_len: int = 4
) -> None:
    """Fail naming the artefacts and canary ids (never the values) if any canary leaked."""
    found = leaks(artefacts, canaries, min_len=min_len)
    assert not found, f"{len(found)} canary leak(s): {sorted(found)}"
