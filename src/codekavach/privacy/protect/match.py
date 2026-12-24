"""Whether a file holds protected code, and whether a request holds a protected value.

Owning epic: E25.

``CodeMatcher`` answers for one file of the scan. The policy engine asks it like any other axis of
the policy (``PolicyEngine(protected=...)``), so one answer covers every way code can get into a
payload: the candidate's own files, the files a slice, a stub or a context round reaches, the
functions discovery picks and the routers the model is asked about.

A file is protected when

* its path is one that was registered: the original stays protected however it is edited; or
* one of its functions shares at least ``THRESHOLD`` of its fingerprints with a registered one. The
  share is taken of the smaller of the two, so an excerpt of a protected function counts, and so
  does a protected function pasted into a longer one; or
* it could not be compared (it has no syntax tree, or the comparison failed): fail closed (I4).

A match can only withhold more: it adds a contribution to a decision whose strictest one wins.
"""

import threading
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar, Final, Literal, Self

from codekavach.core.log import get_logger
from codekavach.core.models import DataClassification
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.ingest.langdetect import detect_language
from codekavach.parsing.models import ParsedFile
from codekavach.privacy.protect.fingerprint import Unit, units_of
from codekavach.privacy.protect.store import (
    FILE_NAME,
    KEY_BYTES,
    ProtectAction,
    ProtectKey,
    ProtectStore,
    path_hash,
)
from codekavach.privacy.protect.values import ValueMatcher
from codekavach.privacy.slicing.forms import form_of

_log = get_logger("codekavach.privacy.protect")
THRESHOLD: Final = 0.6
NOT_COMPARED: Final = "not compared"
Reason = Literal["registered", "copy", "not_compared"]


@dataclass(frozen=True, slots=True)
class ProtectedHit:
    """Why a file is protected. Local only: a label and a function name are client data."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    action: ProtectAction
    label: str
    reason: Reason
    function: str = ""
    line: int = 0
    share: float = 1.0  # how much of the smaller function is the same


def _treeless_by_name(path: str) -> bool:
    return form_of(path, detect_language(path, b"")) is not None


class CodeMatcher:
    """The protected-content verdict of each file, computed once per file."""

    def __init__(
        self,
        store: ProtectStore,
        key: ProtectKey,
        files: Mapping[str, ParsedFile],
        treeless: Callable[[str], bool] | None = None,
    ) -> None:
        self._key = key
        self._files = files
        # What can be sent and has no syntax tree to compare.
        self._treeless = treeless or _treeless_by_name
        self._print_key = key.part("code")
        self._entries = tuple(entry for entry in store.entries if entry.kind == "code")
        self._sizes: list[tuple[int, int]] = []  # of each function: its entry and its prints
        self._functions: dict[bytes, list[int]] = {}
        for position, entry in enumerate(self._entries):
            for code in entry.code:
                for value in code.prints:
                    self._functions.setdefault(value, []).append(len(self._sizes))
                self._sizes.append((position, len(code.prints)))
        self._known: dict[str, tuple[ProtectedHit, ...]] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"CodeMatcher({len(self._sizes)} functions)"

    def __call__(self, path: str) -> tuple[ProtectedHit, ...]:
        """Every registration ``path`` matches, the strictest first; empty when it matches none."""
        if not self._entries:
            return ()
        with self._lock:
            known = self._known.get(path)
            if known is None:
                known = self._known[path] = self._hits(path)
        return known

    def _hits(self, path: str) -> tuple[ProtectedHit, ...]:
        hashed = path_hash(self._key, path)
        found = {
            position: ProtectedHit(entry.action, entry.label, "registered")
            for position, entry in enumerate(self._entries)
            if hashed in entry.paths
        }
        try:
            parsed = self._files.get(path)
            if parsed is None and self._treeless(path):
                raise ValueError("no syntax tree")  # a manifest can hold a script, SQL a function
            if parsed is not None:  # any other file without a parse is never cut into a payload
                if parsed.tree is None:
                    raise ValueError("no syntax tree")
                for unit in units_of(parsed, self._print_key):
                    for position, hit in self._matches(unit):
                        if position not in found or found[position].share < hit.share:
                            found[position] = hit
        except Exception as error:  # noqa: BLE001 - fail closed; the text may quote code
            _log.warning("protected_content_not_compared", error_type=type(error).__name__)
            return (ProtectedHit(ProtectAction.BLOCK, NOT_COMPARED, "not_compared"),)
        return tuple(sorted(found.values(), key=lambda hit: hit.action is not ProtectAction.BLOCK))

    def _matches(self, unit: Unit) -> list[tuple[int, ProtectedHit]]:
        """The registrations ``unit`` is a copy of, with how much of it is the same."""
        shared: Counter[int] = Counter()
        for value in unit.prints:
            shared.update(self._functions.get(value, ()))
        found: list[tuple[int, ProtectedHit]] = []
        for function, count in shared.items():
            position, size = self._sizes[function]
            share = count / min(size, len(unit.prints))
            if share >= THRESHOLD:
                entry = self._entries[position]
                found.append(
                    (
                        position,
                        ProtectedHit(
                            entry.action, entry.label, "copy", unit.name, unit.start_line, share
                        ),
                    )
                )
        return found


@dataclass(frozen=True, slots=True, repr=False)
class Protection:
    """An opened store with its key: what a scan compares with."""

    store: ProtectStore
    key: ProtectKey

    def __repr__(self) -> str:
        return f"Protection({len(self.store.entries)} entries)"

    @classmethod
    def open(cls, path: Path, salt: ScanSalt) -> Self:
        """The store at ``path`` under the key of ``salt``.

        Raises:
            ProtectError: it exists and cannot be trusted; nothing may be sent.
        """
        key = ProtectKey.from_salt(salt)
        return cls(ProtectStore.load(path, key), key)

    def code_matcher(
        self, files: Mapping[str, ParsedFile], treeless: Callable[[str], bool] | None = None
    ) -> Callable[[str], tuple[ProtectedHit, ...]]:
        """The verdict per file over the parsed ``files``.

        ``treeless`` says which other files a payload can be made of; without it their names do.
        Nothing can be compared in them, so they are kept back while code is registered (I4).
        """
        return CodeMatcher(self.store, self.key, files, treeless)

    def matches(self, files: Mapping[str, ParsedFile]) -> list[dict[str, Any]]:
        """Every hit in ``files`` in the form that people are shown. Local only."""
        match = self.code_matcher(files)
        return [
            {
                "path": path,
                "action": hit.action.value,
                "label": hit.label,
                "reason": hit.reason,
                "function": hit.function,
                "line": hit.line,
                "same_pct": round(100 * hit.share),
            }
            for path in files
            for hit in match(path)
        ]

    def value_matcher(self) -> ValueMatcher:
        """The search for registered values in a request."""
        return ValueMatcher(self.store.values, self.key.part("value"))


NO_PROTECTION: Final = Protection(ProtectStore(), ProtectKey(bytes(KEY_BYTES)))
"""What a project has that registered nothing."""


def store_path(state_dir: Path) -> Path:
    """Where the command line keeps the store of a project."""
    return state_dir / FILE_NAME
