"""The standards that name weaknesses themselves: one table each, in one shared row format.

Owning epic: E29. ``data/standards/*.yaml`` hold the OWASP API, MASVS, mobile, CI/CD, LLM,
business-logic, WSTG and proactive-control lists, the SEI CERT rules, MITRE's list of exploited
weaknesses and the OpenCRE requirements. A row holds an identifier, a title of at most 200
characters, an address and the CWE numbers of the publisher (``cwe``, basis official) or of our own
reading (``derived``); there is no field for the text of a standard.
``tools/dev/gen_standard_tables.py`` writes them.

A list about one kind of code applies to findings in such code only: a broken object level
authorisation is an API risk when a request can reach it, and not in a command-line tool, and
uncontrolled consumption is a risk of LLM applications where the code calls a model.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar, Final, Literal

from pydantic import Field, model_validator

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.taxonomy import CweId, TaxonomyRef

MAX_TITLE: Final = 200
Applies = Literal["all", "request-handler", "mobile", "pipeline", "language-model"]
APPLIES_TO: Final[dict[str, str]] = {
    "all": "every finding",
    "request-handler": "code that a network request reaches",
    "mobile": "the code of a mobile application",
    "pipeline": "the configuration of a build pipeline",
    "language-model": "code that calls a language model",
}
MODEL_WEAKNESSES: Final = frozenset({1426, 1427, 1434})
"""The weaknesses that exist only in code around a generative model, by their MITRE definition."""
MOBILE_LANGUAGES: Final = frozenset({"java", "kotlin"})
_PIPELINE: Final = re.compile(
    r"(^|/)(\.github/(workflows|actions)/.+\.ya?ml|\.gitlab-ci\.ya?ml|Jenkinsfile"
    r"|azure-pipelines\.ya?ml|bitbucket-pipelines\.ya?ml|\.circleci/config\.ya?ml)$"
)


class StandardRow(KavachModel):
    """One entry of a standard."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=MAX_TITLE)
    url: str | None = Field(default=None, pattern=r"^https://")
    languages: tuple[str, ...] = ()
    """The languages of the entry; empty when it is not about a language."""
    cwe: tuple[CweId, ...] = ()
    derived: tuple[CweId, ...] = ()


class StandardTable(KavachModel):
    """One standard, or one edition of it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    schema_version: Literal[1]
    framework: str
    title: str
    version: str
    applies: Applies
    source: str
    files_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    published_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rows: tuple[StandardRow, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_rows(self) -> "StandardTable":
        names = [(row.id, row.languages) for row in self.rows]
        if len(set(names)) != len(names):
            raise ValueError(f"{self.framework}: an identifier stands twice")
        return self


@dataclass(frozen=True, slots=True)
class CodeFacts:
    """What decides which standards apply to a finding; nothing is known by default."""

    language: str = ""
    request_handler: bool = False
    mobile: bool = False
    pipeline: bool = False
    language_model: bool = False

    @classmethod
    def of(
        cls, path: str, language: str, *, network: bool, android: bool, model: bool = False
    ) -> "CodeFacts":
        """The facts of a finding at ``path``.

        ``network`` says that a request reaches it, ``android`` that the project holds an Android
        manifest, without which Java and Kotlin are as likely to run on a server. Swift code
        counts as mobile. ``model`` says that the code calls a language model.
        """
        return cls(
            language=language,
            request_handler=network,
            mobile=path.endswith(".swift") or (android and language in MOBILE_LANGUAGES),
            pipeline=_PIPELINE.search(path) is not None,
            language_model=model,
        )

    def allow(self, table: StandardTable) -> bool:
        """Whether ``table`` is about code like this."""
        return {
            "all": True,
            "request-handler": self.request_handler,
            "mobile": self.mobile,
            "pipeline": self.pipeline,
            "language-model": self.language_model,
        }[table.applies]


NOTHING_KNOWN: Final = CodeFacts()


def parse_standards(tables: Mapping[Path, dict[str, Any]]) -> dict[str, StandardTable]:
    """The tables by framework; each file is named after its own."""
    found: dict[str, StandardTable] = {}
    for path, raw in tables.items():
        table = StandardTable(**raw)
        if path.stem != table.framework:
            raise ValueError(f"{path.name} holds the table of {table.framework!r}")
        found[table.framework] = table
    return found


def standard_refs(
    tables: Mapping[str, StandardTable], cwes: tuple[int, ...], facts: CodeFacts
) -> tuple[TaxonomyRef, ...]:
    """The entries of every standard that applies to a finding with ``cwes``."""
    wanted = set(cwes)
    return tuple(
        TaxonomyRef(
            scheme=table.framework,
            id=row.id,
            title=row.title,
            version=table.version,
            basis="official" if wanted.intersection(row.cwe) else "derived",
            url=row.url,
        )
        for table in tables.values()
        if facts.allow(table)
        for row in table.rows
        if not row.languages or facts.language in row.languages
        if wanted.intersection(row.cwe) or wanted.intersection(row.derived)
    )
