"""Rating detail that ``Finding`` has no field for, carried as typed rows of ``Finding.taxonomy``.

Owning epic: E29. ``Finding`` has a fixed field set (CVSS v4.0, CWE, OWASP, compliance, taxonomy,
impact, likelihood, confidence), so the CVSS v3.1 vector, the nomenclature, EPSS, KEV, LEV, the
SSVC decision, the OWASP bands, the matrix cell and the applied downgrades travel as
``TaxonomyRef`` rows under the reserved schemes below. ``RatingDetails.to_taxonomy_refs`` writes
them and ``RatingDetails.from_finding`` reads them back; every consumer goes through these two
instead of inventing attributes. The reserved schemes never overlap the standards schemes of the
taxonomy mapper (``owasp-top10``, ``owasp-asvs``, ``capec``, ``cwe-top25`` and the compliance
frameworks), so a rating row cannot be taken for a standards row.

The posture score is per scan, not per finding: ``posture`` is reserved for the report document
and is never written by ``to_taxonomy_refs``.
"""

from collections.abc import Callable, Mapping
from datetime import date
from types import MappingProxyType
from typing import ClassVar, Final, Literal

from pydantic import Field

from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.finding import Finding
from codekavach.core.models.taxonomy import TaxonomyRef, format_cwe, parse_cwe
from codekavach.risk.cwe import CweMapping

_log = get_logger(__name__)

SsvcDecision = Literal["track", "track_star", "attend", "act"]

RESERVED_SCHEMES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "cvss-v3.1": "CVSS v3.1 Base vector in id, its score in title.",
        "cvss-nomenclature": "CVSS v4.0 nomenclature: CVSS-B, CVSS-BT, CVSS-BE or CVSS-BTE.",
        "epss": "EPSS probability of exploitation in the next 30 days, five decimals.",
        "epss-percentile": "EPSS percentile, five decimals.",
        "kev": "listed or not_listed in the CISA KEV catalogue; the date added in title.",
        "lev": "LEV likelihood that the CVE was exploited, five decimals.",
        "ssvc": "SSVC decision in id; exploitation and automatability in title.",
        "owasp-risk": "OWASP Risk Rating likelihood and impact bands as likelihood/impact.",
        "risk-matrix": "Five-by-five matrix cell as L<likelihood>I<impact>.",
        "severity-downgrade": "One row per downgrade applied to the severity.",
        "cwe-mapping": "One row per CWE named: MITRE's mapping guidance and the CWE used instead.",
        "posture": "Reserved for the report document's posture score; never on a finding.",
    }
)
MAX_DOWNGRADES: Final = 8
MAX_MAPPINGS: Final = 32
_Row = tuple[str, str, str | None, str | None]


class RatingDetails(KavachModel):
    """Everything a rating decided that ``Finding`` has no field for."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    cvss31_vector: str | None = Field(default=None, max_length=64)
    cvss31_score: float | None = Field(default=None, ge=0.0, le=10.0)
    nomenclature: Literal["CVSS-B", "CVSS-BT", "CVSS-BE", "CVSS-BTE"] | None = None
    epss: float | None = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: float | None = Field(default=None, ge=0.0, le=1.0)
    kev: bool | None = Field(
        default=None, description="Listed in the KEV catalogue; None when none was consulted."
    )
    kev_date_added: date | None = None
    lev: float | None = Field(default=None, ge=0.0, le=1.0)
    ssvc_decision: SsvcDecision | None = None
    ssvc_exploitation: Literal["none", "poc", "active"] | None = None
    ssvc_automatable: bool | None = None
    owasp_likelihood: str | None = Field(default=None, max_length=16)
    owasp_impact: str | None = Field(default=None, max_length=16)
    matrix_likelihood: int | None = Field(default=None, ge=1, le=5)
    matrix_impact: int | None = Field(default=None, ge=1, le=5)
    downgrades: tuple[str, ...] = Field(default=(), max_length=MAX_DOWNGRADES)
    cwe_mapping: tuple[CweMapping, ...] = Field(default=(), max_length=MAX_MAPPINGS)
    cwe_catalogue: str | None = Field(
        default=None, max_length=32, description="The CWE release the guidance was read from."
    )

    def to_taxonomy_refs(self) -> tuple[TaxonomyRef, ...]:
        """The rows to append to ``Finding.taxonomy``, in a fixed order."""
        rows = (*self._cvss_rows(), *self._exploit_rows(), *self._rating_rows())
        return tuple(
            TaxonomyRef(scheme=scheme, id=id_[:64], title=title, version=version, basis="derived")
            for scheme, id_, title, version in rows
        )

    def _cvss_rows(self) -> list[_Row]:
        rows: list[_Row] = []
        if self.cvss31_vector is not None:
            score = None if self.cvss31_score is None else f"{self.cvss31_score:.1f}"
            rows.append(("cvss-v3.1", self.cvss31_vector, score, "3.1"))
        if self.nomenclature is not None:
            rows.append(("cvss-nomenclature", self.nomenclature, None, "4.0"))
        return rows

    def _exploit_rows(self) -> list[_Row]:
        rows: list[_Row] = []
        for scheme, value in (
            ("epss", self.epss),
            ("epss-percentile", self.epss_percentile),
        ):
            if value is not None:
                rows.append((scheme, f"{value:.5f}", None, None))
        if self.kev is not None:
            added = None if self.kev_date_added is None else self.kev_date_added.isoformat()
            rows.append(("kev", "listed" if self.kev else "not_listed", added, None))
        if self.lev is not None:
            rows.append(("lev", f"{self.lev:.5f}", None, None))
        if self.ssvc_decision is not None:
            parts = []
            if self.ssvc_exploitation is not None:
                parts.append(f"exploitation={self.ssvc_exploitation}")
            if self.ssvc_automatable is not None:
                parts.append(f"automatable={'yes' if self.ssvc_automatable else 'no'}")
            rows.append(("ssvc", self.ssvc_decision, ";".join(parts) or None, "ckssvc1"))
        return rows

    def _rating_rows(self) -> list[_Row]:
        rows: list[_Row] = []
        if self.owasp_likelihood is not None and self.owasp_impact is not None:
            rows.append(("owasp-risk", f"{self.owasp_likelihood}/{self.owasp_impact}", None, None))
        if self.matrix_likelihood is not None and self.matrix_impact is not None:
            cell = f"L{self.matrix_likelihood}I{self.matrix_impact}"
            rows.append(("risk-matrix", cell, None, None))
        rows.extend(("severity-downgrade", reason, None, None) for reason in self.downgrades)
        rows.extend(
            ("cwe-mapping", format_cwe(item.cwe), _mapping_text(item), self.cwe_catalogue)
            for item in self.cwe_mapping
        )
        return rows

    @classmethod
    def from_refs(cls, refs: tuple[TaxonomyRef, ...]) -> "RatingDetails":
        """Read the reserved rows of ``refs``; other rows are ignored."""
        values: dict[str, object] = {}
        downgrades: list[str] = []
        mappings: list[CweMapping] = []
        for ref in refs:
            if ref.scheme == "severity-downgrade":
                downgrades.append(ref.id)
            elif ref.scheme == "cwe-mapping":
                mappings.append(_read_mapping(ref))
                values["cwe_catalogue"] = ref.version
            elif ref.scheme in _READERS:
                values.update(_READERS[ref.scheme](ref))
        return cls.model_validate(
            {**values, "downgrades": tuple(downgrades), "cwe_mapping": tuple(mappings)}
        )

    @classmethod
    def from_finding(cls, finding: Finding) -> "RatingDetails":
        """The rating detail carried by ``finding``; the one accessor every consumer uses."""
        return cls.from_refs(finding.taxonomy)


def is_reserved(scheme: str) -> bool:
    """True when ``scheme`` carries rating detail rather than a standards reference."""
    return scheme in RESERVED_SCHEMES


def _mapping_text(item: CweMapping) -> str:
    """``rule;usage=discouraged;used=CWE-284;suggested=CWE-862,CWE-863``."""
    used = "none" if item.used is None else format_cwe(item.used)
    parts = [item.origin, f"usage={item.usage}", f"used={used}"]
    if item.suggested:
        parts.append("suggested=" + ",".join(format_cwe(cwe) for cwe in item.suggested))
    return ";".join(parts)


def _read_mapping(ref: TaxonomyRef) -> CweMapping:
    origin, *rest = (ref.title or "").split(";")
    said = dict(part.partition("=")[::2] for part in rest)
    used = said.get("used", "none")
    return CweMapping.model_validate(
        {
            "cwe": parse_cwe(ref.id),
            "origin": origin,
            "usage": said.get("usage"),
            "used": None if used == "none" else parse_cwe(used),
            "suggested": tuple(
                parse_cwe(cwe) for cwe in said.get("suggested", "").split(",") if cwe
            ),
        }
    )


def _read_cvss31(ref: TaxonomyRef) -> dict[str, object]:
    return {
        "cvss31_vector": ref.id,
        "cvss31_score": None if ref.title is None else float(ref.title),
    }


def _read_kev(ref: TaxonomyRef) -> dict[str, object]:
    added = None if ref.title is None else date.fromisoformat(ref.title)
    return {"kev": ref.id == "listed", "kev_date_added": added}


def _read_ssvc(ref: TaxonomyRef) -> dict[str, object]:
    values: dict[str, object] = {"ssvc_decision": ref.id}
    for part in (ref.title or "").split(";"):
        key, _, value = part.partition("=")
        if key == "exploitation":
            values["ssvc_exploitation"] = value
        elif key == "automatable":
            values["ssvc_automatable"] = value == "yes"
    return values


def _read_owasp(ref: TaxonomyRef) -> dict[str, object]:
    likelihood, _, impact = ref.id.partition("/")
    return {"owasp_likelihood": likelihood, "owasp_impact": impact}


def _read_matrix(ref: TaxonomyRef) -> dict[str, object]:
    likelihood, _, impact = ref.id.removeprefix("L").partition("I")
    return {"matrix_likelihood": int(likelihood), "matrix_impact": int(impact)}


_READERS: Final[Mapping[str, Callable[[TaxonomyRef], dict[str, object]]]] = MappingProxyType(
    {
        "cvss-v3.1": _read_cvss31,
        "cvss-nomenclature": lambda ref: {"nomenclature": ref.id},
        "epss": lambda ref: {"epss": float(ref.id)},
        "epss-percentile": lambda ref: {"epss_percentile": float(ref.id)},
        "kev": _read_kev,
        "lev": lambda ref: {"lev": float(ref.id)},
        "ssvc": _read_ssvc,
        "owasp-risk": _read_owasp,
        "risk-matrix": _read_matrix,
    }
)
