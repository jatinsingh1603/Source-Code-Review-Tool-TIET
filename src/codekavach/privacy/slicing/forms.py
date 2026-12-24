"""The configuration formats and SQL as a slice may hold them: which file is what (E26-02).

Owning epic: E26.

These files have no syntax tree in CodeKavach. They are cut by lines (``strategies.structured``) and
rewritten word by word (``pseudonymise.structured``), and both ask this module what a file is. A
file of any other kind without a grammar (Markdown, a log, GraphQL) has no form and is not sent.
"""

from enum import StrEnum
from pathlib import PurePosixPath
from typing import Final

from codekavach.core.models import Language


class StructuredForm(StrEnum):
    """The kinds of file that are rewritten word by word."""

    YAML = "yaml"
    JSON = "json"
    TOML = "toml"
    XML = "xml"
    PROPERTIES = "properties"
    DOCKERFILE = "dockerfile"
    TERRAFORM = "terraform"
    SQL = "sql"


_BY_LANGUAGE: Final = {
    Language.YAML: StructuredForm.YAML,
    Language.JSON: StructuredForm.JSON,
    Language.TOML: StructuredForm.TOML,
    Language.XML: StructuredForm.XML,
    Language.DOCKERFILE: StructuredForm.DOCKERFILE,
    Language.TERRAFORM: StructuredForm.TERRAFORM,
    Language.SQL: StructuredForm.SQL,
}
_PROPERTIES: Final = frozenset({".properties", ".ini", ".cfg", ".conf", ".env"})


def form_of(path: str, language: Language) -> StructuredForm | None:
    """The form of the file ``path``, or ``None`` when it is code or a kind that is not sent."""
    if language is Language.UNKNOWN:
        name = PurePosixPath(path.lower())
        if name.suffix in _PROPERTIES or name.name == ".env" or name.name.startswith(".env."):
            return StructuredForm.PROPERTIES
    return _BY_LANGUAGE.get(language)
