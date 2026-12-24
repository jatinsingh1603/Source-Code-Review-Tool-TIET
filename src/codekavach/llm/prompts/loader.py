"""Resolve ``(task, version)`` to a prompt template and its hash.

Owning epic: E13. MVP; extended by E23, which adds the prompt library and its evaluation.

Templates are plain Markdown files under ``prompts/<task>/<version>.md`` shipped inside the
package. The hash is SHA-256 of the file's bytes, so a provenance record that names ``triage``,
``v1`` and the hash identifies exactly the wording that was used; editing a published version
changes the hash and is refused at load time: every published template's hash is recorded in
``PUBLISHED`` and ``load_prompt`` fails closed on a mismatch. A wording change is therefore a new
version (``v2``), never an edit of ``v1``, and the new hash goes into ``PUBLISHED`` in the same
commit, where review sees it. See ``docs/process/prompts.md``.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import resources
from typing import Final

from codekavach.core.models.canonical import sha256_hex

_NAME: Final = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_VERSION: Final = re.compile(r"^v[0-9]{1,3}$")


# The SHA-256 of every published template, by (task, version). Editing a file without adding a
# new version makes its hash disagree with this table and the load fail.
PUBLISHED: Final[dict[tuple[str, str], str]] = {
    ("abstract_triage", "v1"): "4a4b7fe36bde54d7901b9c28d695b64ce905011ac86d2117a689b4bddea44ece",
    ("abstract_triage", "v2"): "286c3bada2b8260efbdcd75e64614f3ecf2c9a3161638a4ce66f12837e0ba489",
    ("authz", "v1"): "e7100d6524b367e6a8789b671a17485f86382d5854053500517cc18861806976",
    ("authz", "v2"): "2584fd91be404875ab6d91cedf88a51dda6fae11cf9a2a6e9f0168881c4e4fbb",
    ("authz", "v3"): "0a3113121cb7102b14da75cedb72ec41c8db36fec5d160cdfa1d7a3446ce9c26",
    ("classify", "v1"): "6a9e30d71fe931fb0ec6aaf54cff756da95ec093bafd80492df9d4a15bfd352a",
    ("common", "v1"): "23b52e4d8e52068e69a501b00b9511da0aaa528efdcbf70ce07ea003c08d906e",
    ("common", "v2"): "92c5efd06f29d14ae48d4d7897c2a2c4ef643bb2ee41024d7a7f6678d5477026",
    ("common", "v3"): "10cd326130169cbc6a0e746cee00eb85281258dd671071e245c9870f969439ff",
    ("discover", "v1"): "0f86c493328e550f87a418c7763faef5466feca999a28eede9b4cb34595c2f64",
    ("explain", "v1"): "5cc779f2121dae930cd76e3d59543cf59185cbff83b9753bc74964b7817ac641",
    ("remediate", "v1"): "cff04dc01702173d89520b48c219d714d003f3d27410554b5e2a63491d9e947c",
    ("review", "v1"): "b3bec33dc1cd1240fdcf25d687f38f492bf942a6ea22f68b177fb9927db539c0",
    ("review", "v2"): "205d8995faadec1732a8b05847d01133e918cbaae9484aaa43361a03e2e75a52",
    ("review", "v3"): "37eb39b37c2c66e3d600f33f00ac3954faa5f654d2b09da93f2ea75e046ee54e",
    ("review", "v4"): "c0499d6b4a3ee27b5b6652c9ea27828c4e31e2e3ec5e166616bce72a9f10e87c",
    ("summarise", "v1"): "cb99beffda68cb088cfca58fdd83a746ebbca3bcb31b441242bd7d45de49322a",
    ("summarise", "v2"): "dc851a8235deca91cf804f42aa3935b52f8298ff2b97bf9f41442dfe15551bc7",
    ("triage", "v1"): "20eff69ce05a9ceaeb43decc51278a3c4ddec67a6c88204fec7fb962ebe43b5e",
    ("triage", "v2"): "d3070caa82f466e27f6929c992f83fa08677f058771ce2fcb645f87182fa5c23",
    ("triage", "v3"): "97c8a2b8d9abc3b6946dd83d9efe5300fda50c62e4ada56b93191931afbf6c23",
    ("triage", "v4"): "6923ba777bd8354c3432f3b52f43ce0937653adfa5fd7169eaa9bd7e59388c61",
    ("triage", "v5"): "d302eda65a3c3f21aa2ec0469081fa3b357b2528b8fddc302520841e78f10c83",
}


class PromptNotFoundError(LookupError):
    """No template exists for the requested task and version."""


class PromptIntegrityError(PromptNotFoundError):
    """A template file is not the published text its version names."""


@dataclass(frozen=True, slots=True)
class PromptTemplate:
    """A template text and the hash that identifies it."""

    task: str
    version: str
    text: str
    sha256: str


def load_prompt(task: str, version: str) -> PromptTemplate:
    """The template for ``task`` at ``version``.

    Raises:
        PromptNotFoundError: the names are malformed, the version is not published or the file
            does not exist. The message names the task and version only.
        PromptIntegrityError: the file's hash is not the one recorded for that version.
    """
    if not _NAME.fullmatch(task) or not _VERSION.fullmatch(version):
        raise PromptNotFoundError("malformed prompt name or version")
    resource = resources.files("codekavach.llm.prompts").joinpath(task, f"{version}.md")
    try:
        data = resource.read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        raise PromptNotFoundError(f"no prompt {task}/{version}") from None
    expected = PUBLISHED.get((task, version))
    if expected is None:
        raise PromptNotFoundError(f"prompt {task}/{version} is not published")
    text = data.decode("utf-8")
    digest = sha256_hex(text)
    if digest != expected:
        raise PromptIntegrityError(f"prompt {task}/{version} differs from its published hash")
    return PromptTemplate(task=task, version=version, text=text, sha256=digest)


def prompt_version_id(task: str, version: str) -> str:
    """``"<task>@<version>"``, the identifier a paper or a pinned configuration cites."""
    return f"{task}@{version}"


def published_versions(task: str) -> tuple[str, ...]:
    """The published versions of ``task``, oldest first."""
    return tuple(
        sorted((v for t, v in PUBLISHED if t == task), key=lambda version: int(version[1:]))
    )


def latest_version(task: str) -> str:
    """The newest published version of ``task``.

    Raises:
        PromptNotFoundError: no version of ``task`` is published.
    """
    versions = published_versions(task)
    if not versions:
        raise PromptNotFoundError(f"no published prompt {task}")
    return versions[-1]


def pinned_version(task: str, pin: str) -> str:
    """The newest published version of ``task`` that is not newer than ``pin``.

    Raises:
        PromptNotFoundError: the pin is malformed or no version of ``task`` is that old.
    """
    if not _VERSION.fullmatch(pin):
        raise PromptNotFoundError("malformed prompt version")
    eligible = [v for v in published_versions(task) if int(v[1:]) <= int(pin[1:])]
    if not eligible:
        raise PromptNotFoundError(f"no prompt {task} at or before {pin}")
    return eligible[-1]


def example_files(families: Iterable[str]) -> list[tuple[str, bytes]]:
    """``(file name, bytes)`` of every ``examples/<family>/*.json`` shipped with the package.

    File reading in ``codekavach.llm`` is confined to this module (invariant I2's static guard), so
    the few-shot bank reads its package data through here.
    """
    root = resources.files("codekavach.llm.prompts").joinpath("examples")
    found: list[tuple[str, bytes]] = []
    for family in families:
        folder = root.joinpath(family)
        if folder.is_dir():
            found.extend(
                (entry.name, entry.read_bytes())
                for entry in folder.iterdir()
                if entry.name.endswith(".json")
            )
    return found
