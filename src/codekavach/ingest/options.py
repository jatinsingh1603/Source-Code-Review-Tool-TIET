"""``IngestOptions``: the per-run choices that are flags, not settings (E06-03).

Owning epic: E06.

``--ref``, ``--depth``, ``--git-credential``, ``--stdin-filename``, ``--diff-since``,
``--diff-files-only``, ``--include-deleted`` and ``--subproject`` change what one scan reads, not
how the product is configured, so they travel with the run (in the ``scan.target`` artefact) and
not through the layered settings. The core pipeline carries them as a plain mapping and does not
interpret it;
this module is the only place that turns the mapping into a typed value and checks it.

``--git-credential`` is a secret *reference* (``env:NAME``), never a secret.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from pydantic import ValidationError

from codekavach.core.models import ChangeSet

MAX_SUBPROJECTS: Final = 256
MAX_TEXT: Final = 4096


class OptionsError(ValueError):
    """The mapping holds an option of the wrong type or an out-of-range value."""


@dataclass(frozen=True, slots=True)
class IngestOptions:
    """Typed per-run ingest options; the defaults mean "nothing was asked"."""

    ref: str | None = None
    depth: int = 1
    git_credential: str | None = None
    stdin_filename: str | None = None
    diff_since: str | None = None
    # Read the changed files only, instead of the whole tree.
    diff_files_only: bool = False
    # What differs from ``diff_since``, when the caller compared the trees itself because the stage
    # could not (the server removes the history of a clone, and each of its scans keeps its own
    # records). ``None`` lets the stage resolve ``diff_since``.
    diff_change: ChangeSet | None = None
    include_deleted: bool = False
    subprojects: tuple[str, ...] = ()
    # Whether the tree held uncommitted changes, when the caller copied it from a repository it
    # could ask itself (the server's intake); ``None`` lets the ingest stage ask.
    dirty: bool | None = None

    def to_mapping(self) -> dict[str, object]:
        """The JSON-able form, holding only what differs from the defaults."""
        default = IngestOptions()
        out: dict[str, object] = {}
        for name in (
            "ref",
            "depth",
            "git_credential",
            "stdin_filename",
            "diff_since",
            "diff_files_only",
            "include_deleted",
            "dirty",
        ):
            if getattr(self, name) != getattr(default, name):
                out[name] = getattr(self, name)
        if self.diff_change is not None:
            out["diff_change"] = self.diff_change.model_dump(mode="json", exclude_defaults=True)
        if self.subprojects:
            out["subprojects"] = list(self.subprojects)
        return out

    @classmethod
    def from_mapping(cls, raw: object) -> "IngestOptions":
        """Build from the mapping stored with the target; ``None`` or ``{}`` gives the defaults.

        Raises:
            OptionsError: a value has the wrong type or is out of range. Values are not echoed.
        """
        if raw is None:
            return cls()
        if not isinstance(raw, Mapping):
            raise OptionsError("the ingest options are not a mapping")
        unknown = set(raw) - set(cls.__slots__)
        if unknown:
            raise OptionsError("the ingest options hold an unknown key")
        for name in ("diff_change", "diff_files_only"):
            if raw.get(name) and not raw.get("diff_since"):
                raise OptionsError(f"the ingest option {name!r} needs the base to compare with")
        return cls(
            ref=_text(raw, "ref"),
            depth=_depth(raw),
            git_credential=_text(raw, "git_credential"),
            stdin_filename=_text(raw, "stdin_filename"),
            diff_since=_text(raw, "diff_since"),
            diff_files_only=_flag(raw, "diff_files_only"),
            diff_change=_change(raw),
            include_deleted=_flag(raw, "include_deleted"),
            subprojects=_texts(raw, "subprojects"),
            dirty=None if raw.get("dirty") is None else _flag(raw, "dirty"),
        )


def _change(raw: Mapping[str, object]) -> ChangeSet | None:
    value = raw.get("diff_change")
    if value is None:
        return None
    try:
        change = ChangeSet.model_validate(value)
    except ValidationError:
        raise OptionsError("the ingest option 'diff_change' is not a change set") from None
    if not change.resolved:
        raise OptionsError("the ingest option 'diff_change' says nothing about the base")
    return change


def _text(raw: Mapping[str, object], key: str) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > MAX_TEXT:
        raise OptionsError(f"the ingest option {key!r} is not a short string")
    return value


def _texts(raw: Mapping[str, object], key: str) -> tuple[str, ...]:
    value = raw.get(key)
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)) or len(value) > MAX_SUBPROJECTS:
        raise OptionsError(f"the ingest option {key!r} is not a short list")
    if not all(isinstance(item, str) and len(item) <= MAX_TEXT for item in value):
        raise OptionsError(f"the ingest option {key!r} holds a non-string")
    return tuple(str(item) for item in value)


def _flag(raw: Mapping[str, object], key: str) -> bool:
    value = raw.get(key, False)
    if not isinstance(value, bool):
        raise OptionsError(f"the ingest option {key!r} is not a boolean")
    return value


def _depth(raw: Mapping[str, object]) -> int:
    value = raw.get("depth", 1)
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 1_000_000:
        raise OptionsError("the ingest option 'depth' is not an integer from 1 to 1000000")
    return value
