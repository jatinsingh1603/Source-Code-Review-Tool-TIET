"""Which installed fonts cover a script, as the PDF engine will find them.

Owning epic: E31.

WeasyPrint chooses fonts through fontconfig, so the question is put to the same library. It is
opened directly: ``fc-list`` may not be installed, and ``doctor`` starts no program for a check
that is about a library.
"""

import contextlib
import ctypes
from collections.abc import Mapping
from typing import Any, Final

# The names WeasyPrint opens the library under: Linux, macOS, Windows.
_NAMES: Final = ("libfontconfig.so.1", "libfontconfig.1.dylib", "libfontconfig-1.dll")
_MATCH: Final = 0  # FcResultMatch
# A script is asked for by a language written in it, whose letters fontconfig knows.
LANGUAGES: Final[Mapping[str, str]] = {"devanagari": "hi"}


class _FontSet(ctypes.Structure):
    _fields_ = (
        ("nfont", ctypes.c_int),
        ("sfont", ctypes.c_int),
        ("fonts", ctypes.POINTER(ctypes.c_void_p)),
    )


def _library() -> Any:
    for name in _NAMES:
        with contextlib.suppress(OSError):
            return ctypes.CDLL(name)
    raise OSError("fontconfig is not installed")


def _declared(library: Any) -> Any:
    pointer, text = ctypes.c_void_p, ctypes.c_char_p
    for name, result, arguments in (
        ("FcNameParse", pointer, [text]),
        ("FcObjectSetCreate", pointer, []),
        ("FcObjectSetAdd", ctypes.c_int, [pointer, text]),
        ("FcFontList", ctypes.POINTER(_FontSet), [pointer, pointer, pointer]),
        (
            "FcPatternGetString",
            ctypes.c_int,
            [pointer, text, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)],
        ),
        ("FcFontSetDestroy", None, [ctypes.POINTER(_FontSet)]),
        ("FcObjectSetDestroy", None, [pointer]),
        ("FcPatternDestroy", None, [pointer]),
    ):
        function = getattr(library, name)
        function.restype, function.argtypes = result, arguments
    return library


def find_fonts(script: str) -> tuple[str, ...]:
    """The families of the installed fonts that cover ``script``, sorted.

    Raises:
        KeyError: ``script`` is not one of ``LANGUAGES``.
        OSError: fontconfig is not installed.
    """
    language = LANGUAGES[script]
    library = _declared(_library())
    pattern = library.FcNameParse(f":lang={language}".encode())
    wanted = library.FcObjectSetCreate()
    library.FcObjectSetAdd(wanted, b"family")
    found = library.FcFontList(None, pattern, wanted)
    families = set()
    try:
        for index in range(found.contents.nfont if found else 0):
            family = ctypes.c_char_p()
            font = found.contents.fonts[index]
            if library.FcPatternGetString(font, b"family", 0, ctypes.byref(family)) == _MATCH:
                families.add((family.value or b"").decode("utf-8", "replace"))
    finally:
        if found:
            library.FcFontSetDestroy(found)
        library.FcObjectSetDestroy(wanted)
        library.FcPatternDestroy(pattern)
    return tuple(sorted(families - {""}))
