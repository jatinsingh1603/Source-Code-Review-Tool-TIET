"""The import lines of public packages that a slice uses and does not hold.

Owning epic: E11. Normative layout: docs/ARCHITECTURE.md section 3.

A slice that fills its token budget drops its import lines first. ``sqlite3.connect(path)`` then
names something that nothing in the slice explains, the classifier takes it for a variable of the
client, and the model is asked about ``var_43.connect(path)``. A name in the signature of a stub
had the same fate, because only the code of the slice was searched for used names.

``with_public_imports`` adds those lines after the budget has been spent. Each is written here from
the module and the names of the import, so no text of the file is copied, and only for the
standard library and the packages that the allowlist publishes: they stay in clear by design. The
lines are few and short, and the slice that is stored keeps the budget it was built with.
"""

import re
from collections.abc import Iterator, Sequence
from typing import Final

from codekavach.core.models import CodeSlice, Language, RawCode, Stub, StubReason
from codekavach.parsing import parse
from codekavach.parsing.imports import ImportRef
from codekavach.parsing.scopes import UNRESOLVED
from codekavach.privacy.pseudonymise.allowlist import NoAllowlistError, PublicAllowlist
from codekavach.privacy.pseudonymise.classify import top_package
from codekavach.privacy.slicing.elide import comment_prefix, standalone
from codekavach.privacy.slicing.index import ParseIndex

_WORD: Final = re.compile(r"[A-Za-z_$][\w$]*")
_SCRIPTS: Final = frozenset({Language.JAVASCRIPT, Language.TYPESCRIPT})


def with_public_imports(slice_: CodeSlice, index: ParseIndex) -> CodeSlice:
    """``slice_`` with a stub for each public import that it uses and does not hold."""
    try:
        allowlist = PublicAllowlist.bundled(slice_.language)
    except NoAllowlistError:
        return slice_
    held = {ref.bound for ref, inside in _imports(slice_, index) if inside}
    held |= {stub.symbol for stub in slice_.stubs if stub.reason is StubReason.IMPORT_CONTEXT}
    groups: dict[tuple[str, str], list[ImportRef]] = {}
    for path in _paths(slice_):
        used = _used(slice_, index, path)
        for ref in index.symbols_of(path).imports:
            if ref.bound in used and ref.bound not in held and _is_public(ref, allowlist):
                held.add(ref.bound)
                groups.setdefault((path, _head(ref, slice_.language)), []).append(ref)
    stubs = [
        stub
        for (path, head), refs in groups.items()
        if (stub := _stub(refs, head, path, slice_.language)) is not None
    ]
    if not stubs:
        return slice_
    return slice_.model_copy(update={"stubs": (*slice_.stubs, *stubs)})


def _paths(slice_: CodeSlice) -> tuple[str, ...]:
    """The files that the segments and the stubs of the slice come from."""
    stubs = (stub.path for stub in slice_.stubs if stub.path is not None)
    return tuple(dict.fromkeys((*slice_.files, *stubs)))


def _imports(slice_: CodeSlice, index: ParseIndex) -> Iterator[tuple[ImportRef, bool]]:
    for path in slice_.files:
        for ref in index.symbols_of(path).imports:
            yield ref, slice_.segment_for(path, ref.location.start_line) is not None


def _used(slice_: CodeSlice, index: ParseIndex, path: str) -> frozenset[str]:
    """The names of ``path`` that the slice shows and that no function of the file binds."""
    comment = comment_prefix(slice_.language)
    in_code = {
        symbol.name
        for symbol in index.symbols_of(path).symbols
        if symbol.scope_id in (UNRESOLVED, 0)
        and slice_.segment_for(path, symbol.location.start_line) is not None
    }
    in_stubs = {
        word
        for stub in slice_.stubs
        if stub.path == path
        for line in stub.signature.expose().split("\n")
        if not line.lstrip().startswith(comment)
        for word in _WORD.findall(line)
    }
    return frozenset(in_code | in_stubs)


def _is_public(ref: ImportRef, allowlist: PublicAllowlist) -> bool:
    if ref.origin == "stdlib":
        return True
    top = top_package(ref.module, allowlist.language)
    return ref.origin == "third_party" and not ref.conservative and allowlist.is_public_module(top)


def _takes_member(ref: ImportRef) -> bool:
    return ref.imported is not None and ref.imported not in ("*", "default")


def _head(ref: ImportRef, language: Language) -> str:
    """The start of the statement; imports with one head are written as one statement."""
    if language is Language.PYTHON and _takes_member(ref):
        return f"from {ref.module} import "
    if language in _SCRIPTS and _takes_member(ref):
        return f"{ref.module} {{"
    return f"import {ref.bound}"


def _statement(refs: Sequence[ImportRef], head: str, language: Language) -> str | None:
    """The import statement of ``refs`` (one ``head``), or ``None`` where there is no way to say it.

    Kotlin allows no import after the code, and the other languages bind no name by an import.
    """
    first = refs[0]
    module, taken, bound = first.module, first.imported, first.bound
    names = ", ".join(
        f"{ref.imported} as {ref.bound}" if ref.bound != ref.imported else f"{ref.bound}"
        for ref in refs
    )
    if language is Language.PYTHON:
        whole = f"import {module}" + ("" if bound == module.split(".")[0] else f" as {bound}")
        return f"{head}{names}" if taken is not None else whole
    if language in _SCRIPTS:
        binding = f"{{ {names} }}" if _takes_member(first) else f"* as {bound}"
        return f'import {bound if taken == "default" else binding} from "{module}";'
    written = {
        Language.JAVA: f"import {module}.{names};",
        Language.GO: f'import {first.alias or ""} "{module}"'.replace("  ", " "),
        Language.PHP: f"use {names if module == taken else f'{module}\\{names}'};",
    }
    return written.get(language)


def _stub(refs: Sequence[ImportRef], head: str, path: str, language: Language) -> Stub | None:
    statement = _statement(refs, head, language)
    if statement is None or parse("import", language, standalone(statement, language)).error_count:
        return None
    return Stub(
        symbol=refs[0].bound or refs[0].module,
        signature=RawCode(statement),
        reason=StubReason.IMPORT_CONTEXT,
        path=path,
        line=refs[0].location.start_line,
    )


__all__ = ["with_public_imports"]
