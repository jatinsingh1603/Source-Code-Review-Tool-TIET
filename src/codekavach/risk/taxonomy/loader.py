"""Load and validate the CWE knowledge base and the compliance tables under ``data/``.

Owning epic: E29. The tables are plain YAML with their sources recorded in ``data/SOURCES.yaml``.
Every weakness MITRE publishes is known: ``data/cwe/mitre.json`` holds the official facts,
``data/cwe/assignments.yaml`` places each branch of the hierarchy in a weakness family, and
``data/cwe/catalogue.yaml`` adds our ranks, ASVS mappings and specific advice where we have them.
The directory is found at ``$CODEKAVACH_DATA_DIR`` or next to the source checkout (which is also
the Docker image layout). Loading is strict: an unknown key, an unknown family or control group,
or an invalid CVSS vector fails the load, so a broken table is caught by the tests rather than at
scan time. ``load_knowledge_base()`` is cached per directory.
"""

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, ClassVar, Final, Literal

import yaml
from pydantic import Field, model_validator

from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.taxonomy import CweId, Reference
from codekavach.risk.cvss.v4 import Cvss4Vector
from codekavach.risk.cvss.v31 import Cvss31Vector

_log = get_logger(__name__)
# The C parser of libyaml when PyYAML has it: the same safe subset, several times as fast.
_LOADER: Final = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

DATA_DIR_ENV: Final = "CODEKAVACH_DATA_DIR"
BASELINE_GROUP: Final = "baseline"
FALLBACK_FAMILY: Final = "unclassified"
"""The neutral family of a weakness we have no advice for: baseline controls only."""
GENERIC_FAMILY: Final = "input-validation"
"""The family whose advice says to look for the specific weakness behind missing validation."""

Abstraction = Literal["pillar", "class", "base", "variant", "compound", "category"]
Basis = Literal["official", "derived"]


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
    parent: int | None = None
    """The primary parent in the Research View (CWE-1000); None for a pillar or a category."""
    since: str | None = None
    """The CWE release that introduced the entry, when later than the catalogue's own."""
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
    def url(self) -> str:
        """The MITRE definition page."""
        return f"https://cwe.mitre.org/data/definitions/{self.id}.html"


class OwaspCategory(_Data):
    """An OWASP Top 10 2021 category."""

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
        above = {number for entry in known for number in self._ancestors(entry)}

        def rank(entry: CweEntry) -> int:
            if entry.remediation:
                return 0
            return {FALLBACK_FAMILY: 2, GENERIC_FAMILY: 1}.get(entry.family, 0)

        return min(known, key=lambda entry: (rank(entry), entry.id in above), default=None)

    def _ancestors(self, entry: CweEntry) -> set[int]:
        """The numbers on the way from ``entry`` up to its pillar, itself left out."""
        found: set[int] = set()
        parent = entry.parent
        while parent is not None and parent != entry.id and parent not in found:
            found.add(parent)
            above = self.weaknesses.get(parent)
            parent = above.parent if above is not None else None
        return found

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


def default_data_dir() -> Path:
    """``$CODEKAVACH_DATA_DIR`` when set, else ``data/`` of the checkout or image."""
    override = os.environ.get(DATA_DIR_ENV)
    if override:
        return Path(override)
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "data" / "cwe" / "catalogue.yaml"
        if candidate.is_file():
            return parent / "data"
    return here.parents[4] / "data"


def _read(path: Path) -> dict[str, Any]:
    try:
        loaded = yaml.load(path.read_text(encoding="utf-8"), Loader=_LOADER)  # noqa: S506 - safe
    except (OSError, yaml.YAMLError) as error:
        raise KnowledgeBaseError(f"cannot read {path.name}: {error}") from error
    if not isinstance(loaded, dict):
        raise KnowledgeBaseError(f"{path.name} must hold a mapping")
    return loaded


def _read_json(path: Path) -> dict[str, Any]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise KnowledgeBaseError(f"cannot read {path.name}: {error}") from error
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
        current = published.get(current, {}).get("parent")
    return FALLBACK_FAMILY


def _weaknesses(directory: Path) -> tuple[str, dict[int, CweEntry]]:
    """The catalogue version and every weakness: MITRE's facts, then our additions over them."""
    catalogue = _read(directory / "catalogue.yaml")
    release = _read_json(directory / "mitre.json")
    version = str(catalogue["catalogue_version"])
    if (published_version := release["releases"][0]["version"]) != version:
        raise ValueError(f"catalogue.yaml is for CWE {version}, mitre.json for {published_version}")
    published = {int(number): row for number, row in release["entries"].items()}
    assigned = _assignments(_read(directory / "assignments.yaml")["families"], published)
    rows: dict[int, dict[str, Any]] = {
        number: {
            **row,
            "id": number,
            "family": _family_of(number, assigned, published),
            "owasp_basis": "official",
            "summary_basis": "official",
        }
        for number, row in published.items()
    }
    for row in catalogue["weaknesses"]:
        number = int(row["id"])
        basis = {"summary_basis": "derived"} if row.get("summary") else {}
        rows[number] = {**rows.get(number, {}), **row, **basis}
    return version, {number: CweEntry(**row) for number, row in rows.items()}


def _controls(raw: dict[str, Any]) -> dict[str, tuple[Control, ...]]:
    groups: dict[str, tuple[Control, ...]] = {}
    for name, frameworks in raw.items():
        rows: list[Control] = []
        for framework, controls in (frameworks or {}).items():
            rows.extend(Control(framework=framework, **row) for row in controls or ())
        groups[name] = tuple(rows)
    return groups


def parse_knowledge_base(directory: Path) -> KnowledgeBase:
    """Read every table under ``directory``; raises KnowledgeBaseError when one is invalid."""
    try:
        version, weaknesses = _weaknesses(directory / "cwe")
        families = _read(directory / "cwe" / "families.yaml")
        owasp = _read(directory / "taxonomy" / "owasp-top10-2021.yaml")
        compliance = _read(directory / "compliance" / "controls.yaml")
        sources = _read(directory / "SOURCES.yaml")
        return KnowledgeBase(
            catalogue_version=version,
            controls_version=str(compliance.get("schema_version", 1)),
            weaknesses=weaknesses,
            families={key: Family(key=key, **value) for key, value in families["families"].items()},
            owasp={
                key: OwaspCategory(id=key, **value) for key, value in owasp["categories"].items()
            },
            owasp_version=str(owasp["version"]),
            frameworks={
                key: Framework(id=key, **value) for key, value in compliance["frameworks"].items()
            },
            groups=_controls(compliance["groups"]),
            sources={key: Source(id=key, **value) for key, value in sources["sources"].items()},
            directory=str(directory),
        )
    except KnowledgeBaseError:
        raise
    except (KeyError, TypeError, ValueError) as error:
        raise KnowledgeBaseError(f"invalid knowledge base under {directory}: {error}") from error


@lru_cache(maxsize=4)
def _cached(directory: str) -> KnowledgeBase:
    return parse_knowledge_base(Path(directory))


def load_knowledge_base(directory: Path | None = None) -> KnowledgeBase | None:
    """The knowledge base, or None (with one warning) when the data files are unavailable."""
    path = (directory or default_data_dir()).resolve()
    try:
        return _cached(str(path))
    except KnowledgeBaseError as error:
        _log.warning("risk_knowledge_base_unavailable", reason=str(error)[:300])
        return None
