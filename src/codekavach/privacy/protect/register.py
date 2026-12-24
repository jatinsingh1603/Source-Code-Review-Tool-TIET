"""Registering code and values: from files on this machine to an entry of the store.

Owning epic: E25.

Fingerprints that also occur in the project's vendored files are left out of an entry: they are
common code, and a match on them would withhold files that have nothing to do with it. This is
decided here, when the operator registers, and never during a scan, so that nobody can switch the
protection off by adding a copy of the protected code to a vendor directory.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from codekavach.config import Settings
from codekavach.core.models.text import split_lines
from codekavach.ingest.discovery import discover
from codekavach.ingest.models import SourceFile
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.stage import LazyAst
from codekavach.privacy.protect.errors import RegistrationError
from codekavach.privacy.protect.fingerprint import MIN_PRINTS, units_of
from codekavach.privacy.protect.store import (
    CodePrint,
    Entry,
    ProtectAction,
    ProtectKey,
    new_entry,
    path_hash,
)
from codekavach.privacy.protect.values import (
    MAX_VALUE_LENGTH,
    MIN_VALUE_LENGTH,
    HashedValue,
    hash_value,
)

MAX_VALUES: Final = 50_000


@dataclass(frozen=True, slots=True)
class Registered:
    """An entry and what the operator should know about it."""

    entry: Entry
    not_compared: tuple[str, ...] = ()  # files whose copies cannot be recognised
    common: int = 0  # functions left out because the vendored code has them too


def _inside(root: Path, path: Path) -> Path:
    """``path`` as an existing path below ``root``."""
    target = path if path.is_absolute() else root / path
    if not target.exists():
        raise RegistrationError("there is no such file or directory in the project")
    resolved, base = target.resolve(), root.resolve()
    if not resolved.is_relative_to(base):
        raise RegistrationError("the path is outside the project")
    return resolved


def register_code(
    root: Path,
    path: Path,
    *,
    settings: Settings,
    key: ProtectKey,
    label: str,
    action: ProtectAction = ProtectAction.BLOCK,
    own_output: Sequence[Path] = (),
) -> Registered:
    """The entry for the code at ``path``, a file or directory of the project at ``root``.

    Raises:
        RegistrationError: there is no code there that could be recognised in another place.
    """
    target = _inside(root, path)
    wanted = target.relative_to(root.resolve()).as_posix()
    files = {file.path: file for file in discover(root, settings, own_output=own_output)}
    ast = LazyAst(root, files, settings.parsing)
    code_key = key.part("code")
    below = "" if wanted == "." else f"{wanted}/"
    chosen = [name for name in files if name == wanted or name.startswith(below)]
    if not chosen:
        raise RegistrationError("a scan reads no file there, so there is nothing to protect")
    vendored = _vendored(files, ast, code_key, leaving=frozenset(chosen))
    code: list[CodePrint] = []
    not_compared: list[str] = []
    small = common = 0
    for name in chosen:
        parsed = ast.get(name)
        units = units_of(parsed, code_key) if parsed is not None else ()
        if not units:
            not_compared.append(name)
        for unit in units:
            own = unit.prints - vendored
            if not unit.prints:
                small += bool(unit.name)
            elif len(own) < MIN_PRINTS:
                common += 1
            else:
                code.append(CodePrint(unit.tokens, own))
    if not code:
        raise RegistrationError(
            "no function there has enough code of its own to be recognised in another place; "
            "privacy.never_send protects the path itself"
        )
    entry = new_entry(
        label,
        action,
        code=tuple(code),
        paths=frozenset(path_hash(key, name) for name in chosen),
        too_small=small,
    )
    return Registered(entry, tuple(not_compared), common)


def _vendored(
    files: Mapping[str, SourceFile],
    ast: Mapping[str, ParsedFile],
    key: bytes,
    *,
    leaving: frozenset[str],
) -> frozenset[bytes]:
    """The fingerprints of the project's third-party files, except those being registered."""
    found: set[bytes] = set()
    for name, file in files.items():
        if file.is_vendored and name not in leaving and (parsed := ast.get(name)) is not None:
            for unit in units_of(parsed, key):
                found |= unit.prints
    return frozenset(found)


def value_lines(text: str) -> list[tuple[int, str]]:
    """``(line, value)`` of a values file: one per line, ``#`` starts a comment line.

    A value that begins with ``#`` is written with a backslash before it.
    """
    found: list[tuple[int, str]] = []
    for number, line in enumerate(split_lines(text.removeprefix("\ufeff")), start=1):
        value = line.strip()
        if value and not value.startswith("#"):
            found.append((number, value[1:] if value.startswith("\\#") else value))
    return found


def register_values(
    values: Iterable[tuple[int, str]], *, key: ProtectKey, label: str
) -> Registered:
    """The entry for ``values``, given with their line numbers.

    Raises:
        RegistrationError: a value is too short or too long; nothing is registered. The message
            names lines, never a value.
    """
    value_key = key.part("value")
    hashed: dict[bytes, HashedValue] = {}
    refused: list[int] = []
    for number, text in values:
        made = hash_value(text, value_key)
        if made is None:
            refused.append(number)
        else:
            hashed[made.digest] = made
    if refused:
        shown = ", ".join(map(str, refused[:10])) + (" and more" if len(refused) > 10 else "")
        raise RegistrationError(
            f"a value needs {MIN_VALUE_LENGTH} to {MAX_VALUE_LENGTH} letters and digits, because "
            f"a shorter one is easy to guess and matches unrelated text (line {shown})",
            lines=tuple(refused),
        )
    if not hashed:
        raise RegistrationError("there is no value to register")
    if len(hashed) > MAX_VALUES:
        raise RegistrationError(f"one entry holds at most {MAX_VALUES} values")
    # A value is only ever blocked: the guard sees a finished request, not a file.
    return Registered(new_entry(label, ProtectAction.BLOCK, values=tuple(hashed.values())))
