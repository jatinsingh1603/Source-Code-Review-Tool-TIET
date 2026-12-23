"""Remove what a benchmark's own naming says about the answer, before the copy is scanned (#279).

Owning epic: E36.

Synthetic suites write the answer into names and comments: ``CWE89_SQL_Injection__..._bad``,
``/* POTENTIAL FLAW */``, ``/sqli-00/BenchmarkTest00001``. Those are ground truth
(``docs/eval/DATA_HYGIENE.md``), so they must not reach a prompt at any level, and L1 sends names in
clear. ``Decontaminator`` replaces them in the scanned copy only:

* a name that carries a case id or an answer becomes a neutral name derived from its hash, the
  same everywhere, so calls and class names still agree;
* a comment that states the answer is blanked, with its line breaks kept, so labelled line numbers
  stay valid;
* a path is renamed the same way, and ``original`` maps it back when findings are matched with the
  labels.

The same treatment applies to every arm. A layout without tell-tales is copied unchanged.
"""

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

_LETTERS: Final = "abcdefghijklmnop"
_COMMENT: Final = re.compile(r"/\*.*?\*/|(?<!:)//[^\n]*", re.DOTALL)
_NOT_NEWLINE: Final = re.compile(r"[^\n]")
MAX_TEXT_BYTES: Final = 5_000_000


@dataclass(frozen=True)
class TellTales:
    """What to replace: ``names`` as whole matches, ``comments`` as the comments that match."""

    names: tuple[re.Pattern[str], ...] = ()
    comments: re.Pattern[str] | None = None

    def __bool__(self) -> bool:
        return bool(self.names) or self.comments is not None


def juliet_tell_tales() -> TellTales:
    """Case names, names with ``good`` or ``bad`` as a word, and the comments that mark the flaw.

    The C and C++ suites also use the words inside a name (``helperBad``, ``dataGoodBuffer``) and
    in the macros around each half of a case (``OMITBAD``).
    """
    return TellTales(
        names=(
            re.compile(r"\bCWE\d+_\w+"),
            re.compile(r"\b(?:bad|good)(?:[A-Z0-9_]\w*)?\b"),
            re.compile(r"\b\w*(?:[a-z0-9_](?:Bad|Good)|_(?:bad|good))(?:[A-Z0-9_]\w*)?\b"),
            re.compile(r"\bOMIT(?:BAD|GOOD)\b"),
        ),
        comments=re.compile(r"(?i)flaw|\bfix\b|bad|good|\bcwe\b|vulnerab|weakness"),
    )


def owasp_tell_tales(categories: Sequence[str]) -> TellTales:
    """Test case names, and the category in each servlet's path (``/sqli-00/``)."""
    names = [re.compile(r"\bBenchmarkTest\d+")]
    known = sorted({re.escape(category) for category in categories if category})
    if known:
        names.append(re.compile(rf"(?<=/)(?:{'|'.join(known)})-\d+(?=/)"))
    return TellTales(names=tuple(names))


def neutral_name(name: str) -> str:
    """A stable stand-in for ``name`` that says nothing about it; valid in every language."""
    digest = hashlib.sha256(name.encode("utf-8")).digest()
    return "Unit" + "".join(_LETTERS[byte % 16] for byte in digest[:10])


@dataclass
class Decontaminator:
    """Applies ``TellTales`` to paths and text and remembers how to undo a renamed path."""

    tell_tales: TellTales
    removed: int = 0
    _originals: dict[str, str] = field(default_factory=dict)

    def _rename(self, text: str) -> str:
        for pattern in self.tell_tales.names:
            text, count = pattern.subn(lambda match: neutral_name(match.group()), text)
            self.removed += count
        return text

    def path(self, relative: str) -> str:
        """The path of ``relative`` in the scanned copy."""
        renamed = self._rename(relative)
        self._originals[renamed] = relative
        return renamed

    def original(self, relative: str) -> str:
        """The dataset's own path of a file of the scanned copy."""
        return self._originals.get(relative, relative)

    def text(self, source: str) -> str:
        """``source`` without tell-tales; the number of lines and their order do not change."""
        comments = self.tell_tales.comments
        if comments is not None:

            def blank(match: re.Match[str]) -> str:
                if comments.search(match.group()) is None:
                    return match.group()
                self.removed += 1
                return _NOT_NEWLINE.sub(" ", match.group())

            source = _COMMENT.sub(blank, source)
        return self._rename(source)

    def apply(self, root: Path) -> None:
        """Rewrite the files below ``root`` in place; a file that is not text is only renamed."""
        if not self.tell_tales:
            return
        for file in sorted(path for path in root.rglob("*") if path.is_file()):
            relative = file.relative_to(root).as_posix()
            target = root / self.path(relative)
            data = file.read_bytes()
            if len(data) <= MAX_TEXT_BYTES:
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    text = None
                if text is not None:
                    data = self.text(text).encode("utf-8")
            file.unlink()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        for directory in sorted((p for p in root.rglob("*") if p.is_dir()), reverse=True):
            if not any(directory.iterdir()):
                directory.rmdir()
