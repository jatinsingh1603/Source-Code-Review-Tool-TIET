"""Load and validate the CWE knowledge base and the compliance tables under ``data/``.

Owning epic: E29. The tables are plain YAML with their sources recorded in ``data/SOURCES.yaml``.
Every weakness MITRE publishes is known: ``data/cwe/mitre.json`` holds the official facts,
``data/cwe/assignments.yaml`` places each branch of the hierarchy in a weakness family, and
``data/cwe/catalogue.yaml`` adds our ASVS mappings and specific advice where we have them. The
OWASP Top 10 and the CWE Top 25 exist in several editions; ``Editions`` names the ones to use, and
every edition printed anywhere comes from the table it was read from.
The directory is found at ``$CODEKAVACH_DATA_DIR`` or next to the source checkout (which is also
the Docker image layout). Loading is strict: an unknown key, an unknown family or control group,
or an invalid CVSS vector fails the load, so a broken table is caught by the tests rather than at
scan time. ``load_knowledge_base()`` is cached per directory and editions.
"""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, ClassVar, Final, Literal, NamedTuple

import yaml
from pydantic import Field, model_validator

from codekavach.core.cwe import MappingUsage, ancestors_of, default_data_dir
from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.taxonomy import CweId, Reference
from codekavach.risk.cvss.v4 import Cvss4Vector
from codekavach.risk.cvss.v31 import Cvss31Vector
from codekavach.risk.taxonomy.standards import StandardTable, parse_standards

_log = get_logger(__name__)
# The C parser of libyaml when PyYAML has it: the same safe subset, several times as fast.
_LOADER: Final = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

BASELINE_GROUP: Final = "baseline"
FALLBACK_FAMILY: Final = "unclassified"
"""The neutral family of a weakness we have no advice for: baseline controls only."""
GENERIC_FAMILY: Final = "input-validation"
"""The family whose advice says to look for the specific weakness behind missing validation."""

Abstraction = Literal["pillar", "class", "base", "variant", "compound", "category"]
Basis = Literal["official", "derived"]


class Editions(NamedTuple):
    """Which edition of the yearly lists to use; None means the newest one shipped."""

    owasp_top10: str | None = None
    cwe_top25: str | None = None


NEWEST: Final = Editions()


class KnowledgeBaseError(ValueError):
    """A data table is missing or invalid."""


class _Data(KavachModel):
    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA


class ThreatFactors(_Data):
    """OWASP Risk Rating likelihood factors (0 to 9) typical of a weakness family."""

    skill: int = Field(ge=0, le=9)
    motive: int = Field(ge=0, le=9)
    opportunity: int = Field(ge=0, le=9)
    size: int = Field(ge=0, le=9)
    ease_of_discovery: int = Field(ge=0, le=9)
    ease_of_exploit: int = Field(ge=0, le=9)
    awareness: int = Field(ge=0, le=9)
    intrusion_detection: int = Field(ge=0, le=9)


class Family(_Data):
    """A weakness family: default vectors, threat factors, remediation and control groups."""

    key: str
    title: str
    cvss4: str
    cvss31: str
    threat: ThreatFactors
    remediation: str
    references: tuple[Reference, ...] = ()
    compliance: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _check_vectors(self) -> "Family":
        Cvss4Vector.parse(self.cvss4)
        Cvss31Vector.parse(self.cvss31)
        return self


class CweEntry(_Data):
    """One weakness of the knowledge base."""

    id: CweId
    name: str = Field(min_length=1, max_length=300)
    abstraction: Abstraction
    family: str
    summary: str = ""
    top25: int | None = Field(default=None, ge=1, le=25)
    owasp: str | None = Field(default=None, pattern=r"^A(0[1-9]|10)$")
    owasp_basis: Basis = "derived"
    asvs: tuple[str, ...] = ()
    capec: tuple[int, ...] = ()
    remediation: str | None = None
    parents: tuple[int, ...] = ()
    """The parents in the Research View (CWE-1000), the primary one first; none for a pillar."""
    group: int | None = None
    """The category of the entry in the Comprehensive Categorization (view CWE-1400)."""
    usage: MappingUsage = "allowed"
    suggest: tuple[int, ...] = ()
    """The entries MITRE suggests instead of this one, or as more specific ones."""
    deprecated: bool = False
    summary_basis: Basis = "derived"
    """``official`` when the summary is MITRE's own definition, to be quoted with its source."""
    cvss4: str | None = None
    cvss31: str | None = None
    """Default Base vectors of this weakness, where those of its family do not describe it."""
    cvss_reason: str | None = Field(default=None, min_length=1, max_length=300)

    @model_validator(mode="after")
    def _check_vectors(self) -> "CweEntry":
        given = (self.cvss4, self.cvss31, self.cvss_reason)
        if any(given) and not all(given):
            raise ValueError(f"CWE-{self.id}: cvss4, cvss31 and cvss_reason must be given together")
        if self.cvss4 is not None and self.cvss31 is not None:
            Cvss4Vector.parse(self.cvss4)
            Cvss31Vector.parse(self.cvss31)
        return self

    @property
    def parent(self) -> int | None:
        """The primary parent in the Research View; None for a pillar or a category."""
        return self.parents[0] if self.parents else None

    @property
    def url(self) -> str:
        """The MITRE definition page."""
        return f"https://cwe.mitre.org/data/definitions/{self.id}.html"


class OwaspCategory(_Data):
    """A category of the OWASP Top 10 edition in use."""

    id: str
    title: str
    url: str


class Framework(_Data):
    """A compliance framework and the source it is cited from."""

    id: str
    title: str
    version: str
    source: str
    review: Literal["reviewed", "draft"] = "reviewed"
    """``draft`` while an overlay awaits its review; the annex then omits clause numbers."""


class Control(_Data):
    """One clause of a framework that a control group maps to."""

    framework: str
    id: str
    title: str
    basis: Basis = "derived"


class Source(_Data):
    """A document a table draws on."""

    id: str
    title: str
    publisher: str
    url: str
    version: str | None = None
    used_for: str = ""
    licence: str | None = None


class KnowledgeBase(_Data):
    """Every table, validated and cross-checked."""

    catalogue_version: str
    controls_version: str = "1"
    weaknesses: dict[int, CweEntry]
    families: dict[str, Family]
    owasp: dict[str, OwaspCategory]
    owasp_version: str
    owasp_table: str
    """The table the edition was read from, relative to ``data/``."""
    top25_version: str
    asvs: dict[str, str]
    """Every requirement of the ASVS (``v5.0.0-1.2.4``) with the title of its section."""
    asvs_version: str
    standards: dict[str, StandardTable]
    """The lists of weaknesses under ``data/standards/`` by framework."""
    frameworks: dict[str, Framework]
    groups: dict[str, tuple[Control, ...]]
    sources: dict[str, Source]
    directory: str

    @model_validator(mode="after")
    def _cross_check(self) -> "KnowledgeBase":
        if FALLBACK_FAMILY not in self.families:
            raise ValueError(f"family {FALLBACK_FAMILY!r} is required as the fallback")
        for entry in self.weaknesses.values():
            if entry.family not in self.families:
                raise ValueError(f"CWE-{entry.id} names unknown family {entry.family!r}")
            if entry.owasp is not None and entry.owasp not in self.owasp:
                raise ValueError(f"CWE-{entry.id} names unknown OWASP category {entry.owasp}")
            if unknown := [number for number in entry.asvs if number not in self.asvs]:
                raise ValueError(f"CWE-{entry.id} names unknown ASVS requirement {unknown[0]}")
        return self

    @model_validator(mode="after")
    def _check_standards(self) -> "KnowledgeBase":
        for table in self.standards.values():
            if table.source not in self.sources:
                raise ValueError(f"{table.framework!r} names unknown source {table.source!r}")
            named = {cwe for row in table.rows for cwe in (*row.cwe, *row.derived)}
            if unknown := sorted(named - set(self.weaknesses)):
                raise ValueError(f"{table.framework!r} names unknown weaknesses {unknown}")
        return self

    @model_validator(mode="after")
    def _check_compliance(self) -> "KnowledgeBase":
        for family in self.families.values():
            for group in family.compliance:
                if group not in self.groups:
                    raise ValueError(f"family {family.key!r} names unknown group {group!r}")
        for controls in self.groups.values():
            for control in controls:
                if control.framework not in self.frameworks:
                    raise ValueError(f"unknown framework {control.framework!r}")
        for framework in self.frameworks.values():
            if framework.source not in self.sources:
                raise ValueError(f"framework {framework.id!r} cites unknown source")
        return self

    def entry(self, cwe: int) -> CweEntry | None:
        """The knowledge-base entry of ``cwe``, or None."""
        return self.weaknesses.get(cwe)

    def primary(self, cwes: tuple[int, ...]) -> CweEntry | None:
        """The one of ``cwes`` whose guidance fits best; the first one when several fit equally.

        An advisory or an engine often lists a broad entry before the weakness it is about
        ("CWE-20, CWE-89"). An entry gives way to a listed descendant of its own, missing input
        validation gives way to any weakness with guidance, and one without guidance to all.
        """
        known = [entry for cwe in cwes if (entry := self.weaknesses.get(cwe)) is not None]
        above = {number for entry in known for number in self.ancestors(entry.id)}

        def rank(entry: CweEntry) -> int:
            if entry.remediation:
                return 0
            return {FALLBACK_FAMILY: 2, GENERIC_FAMILY: 1}.get(entry.family, 0)

        return min(known, key=lambda entry: (rank(entry), entry.id in above), default=None)

    def top25_ranks(self) -> tuple[CweEntry, ...]:
        """The weaknesses of the CWE Top 25 edition in use, by rank."""
        ranked = [entry for entry in self.weaknesses.values() if entry.top25 is not None]
        return tuple(sorted(ranked, key=lambda entry: entry.top25 or 0))

    def ancestors(self, cwe: int) -> frozenset[int]:
        """Every entry above ``cwe`` in the Research View, itself left out."""
        return ancestors_of(cwe, self.weaknesses)

    def family_for(self, cwes: tuple[int, ...]) -> Family:
        """The family of the primary CWE, else the neutral fallback family."""
        entry = self.primary(cwes)
        return self.families[entry.family if entry is not None else FALLBACK_FAMILY]

    def controls_for(self, family: Family) -> tuple[Control, ...]:
        """Baseline controls plus the family's control groups, de-duplicated, in table order."""
        seen: set[tuple[str, str]] = set()
        result: list[Control] = []
        for group in (BASELINE_GROUP, *family.compliance):
            for control in self.groups.get(group, ()):
                key = (control.framework, control.id)
                if key not in seen:
                    seen.add(key)
                    result.append(control)
        return tuple(result)


def _read(path: Path) -> dict[str, Any]:
    try:
        loaded = yaml.load(path.read_text(encoding="utf-8"), Loader=_LOADER)  # noqa: S506 - safe
    except (OSError, yaml.YAMLError) as error:
        raise KnowledgeBaseError(f"cannot read {path.parent.name}/{path.name}: {error}") from error
    if not isinstance(loaded, dict):
        raise KnowledgeBaseError(f"{path.name} must hold a mapping")
    return loaded


def _read_json(path: Path) -> dict[str, Any]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise KnowledgeBaseError(f"cannot read {path.parent.name}/{path.name}: {error}") from error
    if not isinstance(loaded, dict):
        raise KnowledgeBaseError(f"{path.name} must hold a mapping")
    return loaded


def _assignments(raw: dict[str, Any], known: dict[int, dict[str, Any]]) -> dict[int, str]:
    """The listed weakness numbers with their family; each must exist and be listed once."""
    assigned: dict[int, str] = {}
    for family, numbers in raw.items():
        for number in numbers:
            if number not in known:
                raise ValueError(f"assignments.yaml names CWE-{number}, which MITRE does not list")
            if number in assigned:
                raise ValueError(f"assignments.yaml lists CWE-{number} twice")
            assigned[number] = family
    return assigned


def _family_of(cwe: int, assigned: dict[int, str], published: dict[int, dict[str, Any]]) -> str:
    """The family of the nearest listed weakness on the way from ``cwe`` up to its pillar."""
    current: int | None = cwe
    visited: set[int] = set()
    while current is not None and current not in visited:
        if current in assigned:
            return assigned[current]
        visited.add(current)
        parents = published.get(current, {}).get("parents") or [None]
        current = parents[0]
    return FALLBACK_FAMILY


class _Lists(NamedTuple):
    """The yearly lists in the editions asked for."""

    owasp_version: str
    owasp_table: str
    owasp: dict[str, Any]
    corrections: dict[int, str | None]
    top25_version: str
    ranks: dict[int, int]


OWASP_TABLES: Final = "owasp-top10-*.yaml"


def owasp_editions(directory: Path) -> dict[str, Path]:
    """The OWASP Top 10 tables under ``directory`` by edition, oldest first."""
    found = sorted((directory / "taxonomy").glob(OWASP_TABLES))
    return {path.stem.rpartition("-")[2]: path for path in found}


def _lists(directory: Path, release: dict[str, Any], editions: Editions) -> _Lists:
    tables = owasp_editions(directory)
    owasp = editions.owasp_top10 or max(tables, default="")
    if owasp not in tables:
        raise KnowledgeBaseError(f"no table of the OWASP Top 10 edition {owasp!r}")
    table = _read(tables[owasp])
    if str(table["version"]) != owasp:
        raise KnowledgeBaseError(f"{tables[owasp].name} holds edition {table['version']}")
    top25 = editions.cwe_top25 or max(release["top25"])
    if top25 not in release["top25"]:
        raise KnowledgeBaseError(f"mitre.json has no CWE Top 25 of {top25!r}")
    return _Lists(
        owasp_version=owasp,
        owasp_table=tables[owasp].relative_to(directory).as_posix(),
        owasp=table["categories"],
        corrections=table.get("corrections") or {},
        top25_version=top25,
        ranks={cwe: rank for rank, cwe in enumerate(release["top25"][top25], start=1)},
    )


def _weaknesses(
    directory: Path, release: dict[str, Any], lists: _Lists, asvs: dict[str, Any]
) -> dict[int, CweEntry]:
    """Every weakness: MITRE's and OWASP's facts, then our additions over them."""
    catalogue = _read(directory / "catalogue.yaml")
    published = {int(number): row for number, row in release["entries"].items()}
    assigned = _assignments(_read(directory / "assignments.yaml")["families"], published)
    rows: dict[int, dict[str, Any]] = {}
    for number, row in published.items():
        listed = row.get("owasp", {}).get(lists.owasp_version)
        rows[number] = {
            **row,
            "id": number,
            "family": _family_of(number, assigned, published),
            "owasp": lists.corrections.get(number, listed),
            "owasp_basis": "official",
            "top25": lists.ranks.get(number),
            "asvs": asvs["cwe"].get(number, ()),
            "summary_basis": "official",
        }
    for ours in catalogue["weaknesses"]:
        row = dict(ours)
        number = int(row["id"])
        if number not in rows:
            raise ValueError(f"catalogue.yaml names CWE-{number}, which MITRE does not list")
        if fixed := row.keys() & {"name", "abstraction", "top25", "usage"}:
            raise ValueError(f"CWE-{number}: {min(fixed)} is taken from mitre.json")
        category = row.pop("owasp", {}).get(lists.owasp_version)
        if category is not None:
            if rows[number]["owasp"] is not None:
                raise ValueError(f"CWE-{number} has an official category in {lists.owasp_version}")
            row |= {"owasp": category, "owasp_basis": "derived"}
        if row.get("summary"):
            row["summary_basis"] = "derived"
        rows[number] |= row
    for row in rows.values():
        row["asvs"] = tuple(_asvs_id(asvs, number) for number in row["asvs"])
    return {number: CweEntry(**row) for number, row in rows.items()}


def _asvs_id(asvs: dict[str, Any], number: str) -> str:
    """The form in which the ASVS asks to be cited, which names the edition."""
    return f"v{asvs['version']}-{number}"


def _controls(raw: dict[str, Any]) -> dict[str, tuple[Control, ...]]:
    groups: dict[str, tuple[Control, ...]] = {}
    for name, frameworks in raw.items():
        rows: list[Control] = []
        for framework, controls in (frameworks or {}).items():
            rows.extend(Control(framework=framework, **row) for row in controls or ())
        groups[name] = tuple(rows)
    return groups


def parse_knowledge_base(directory: Path, editions: Editions = NEWEST) -> KnowledgeBase:
    """Read every table under ``directory``; raises KnowledgeBaseError when one is invalid."""
    try:
        release = _read_json(directory / "cwe" / "mitre.json")
        lists = _lists(directory, release, editions)
        asvs = _read(directory / "taxonomy" / "owasp-asvs.yaml")
        weaknesses = _weaknesses(directory / "cwe", release, lists, asvs)
        families = _read(directory / "cwe" / "families.yaml")
        compliance = _read(directory / "compliance" / "controls.yaml")
        sources = _read(directory / "SOURCES.yaml")
        return KnowledgeBase(
            catalogue_version=str(release["release"]["version"]),
            controls_version=str(compliance.get("schema_version", 1)),
            weaknesses=weaknesses,
            families={key: Family(key=key, **value) for key, value in families["families"].items()},
            owasp={key: OwaspCategory(id=key, **value) for key, value in lists.owasp.items()},
            owasp_version=lists.owasp_version,
            owasp_table=lists.owasp_table,
            top25_version=lists.top25_version,
            asvs={
                _asvs_id(asvs, number): section["title"]
                for section in asvs["sections"].values()
                for number in section["requirements"]
            },
            asvs_version=str(asvs["version"]),
            standards=parse_standards(
                {path: _read(path) for path in sorted((directory / "standards").glob("*.yaml"))}
            ),
            frameworks={
                key: Framework(id=key, **value) for key, value in compliance["frameworks"].items()
            },
            groups=_controls(compliance["groups"]),
            sources={key: Source(id=key, **value) for key, value in sources["sources"].items()},
            directory=str(directory),
        )
    except KnowledgeBaseError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise KnowledgeBaseError(f"invalid knowledge base under {directory}: {error}") from error


@lru_cache(maxsize=8)
def _cached(directory: str, editions: Editions) -> KnowledgeBase:
    return parse_knowledge_base(Path(directory), editions)


def load_knowledge_base(
    directory: Path | None = None, editions: Editions = NEWEST
) -> KnowledgeBase | None:
    """The knowledge base, or None (with one warning) when the data files are unavailable."""
    path = (directory or default_data_dir()).resolve()
    try:
        return _cached(str(path), editions)
    except KnowledgeBaseError as error:
        _log.warning("risk_knowledge_base_unavailable", reason=str(error)[:300])
        return None
