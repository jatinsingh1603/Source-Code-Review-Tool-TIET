"""The per-finding audit view: what the detailed-findings section of every format prints.

Owning epic: E30 (E30-02).

``FindingView.from_finding`` turns a ``Finding`` into a flat, renderer-friendly record: a stable
report identifier, both rating axes, the taxonomy and compliance references, evidence with every
secret masked, a data-flow trace table, the model's verdict and description, impact and
remediation text seeded from the local CWE library when the finding carries none. Every renderer
reads views, never raw findings, so the formats cannot drift apart and no format can print an
unmasked secret.

Rating fields that ``Finding`` has no field for (EPSS, KEV, LEV, SSVC, ASVS, CAPEC) are read
through ``RatingDetails.from_finding``: an attribute of that name when a later model version adds
one, otherwise a taxonomy reference of the matching scheme. A field that is absent renders as
"not scored", never as an invented value.
"""

from collections.abc import Collection, Iterable
from typing import Any, ClassVar, Final, Literal

from pydantic import Field

from codekavach.core.cwe import MAPPABLE
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.discovery import DiscoveryResults
from codekavach.core.models.enums import ContextKind, Severity
from codekavach.core.models.finding import Finding, LLMReviewRef, ModelDiscovery
from codekavach.core.models.taxonomy import TaxonomyRef, format_cwe
from codekavach.core.models.verdict import ConsensusSummary, Verification
from codekavach.report.model.compliance import compliance_refs, shown_clauses, standard_schemes
from codekavach.report.model.decisions import DecisionView, change_label, gate_label
from codekavach.report.model.library import (
    CweEntry,
    cwe_name,
    cwe_url,
    in_top25,
    lookup,
    owasp_category,
    weakness,
)
from codekavach.report.model.masking import mask_lines, mask_text
from codekavach.report.model.templates import template_for
from codekavach.risk.details import RatingDetails as StoredDetails
from codekavach.risk.taxonomy.loader import CweEntry as Weakness
from codekavach.risk.taxonomy.loader import load_knowledge_base
from codekavach.risk.taxonomy.mapper import MAX_CAPEC

RiskBand = Literal["critical", "high", "medium", "low", "info"]

_CVSS31_SCHEMES = frozenset({"cvss31", "cvss3.1", "cvss-3.1", "cvss3", "cvss-v3.1"})
_CVSS4_SCHEMES = frozenset({"cvss4", "cvss40", "cvss4.0", "cvss-4.0", "cvss-v4"})
_ASVS_SCHEMES = frozenset({"owasp-asvs", "asvs"})
_CAPEC_SCHEMES = frozenset({"capec"})
_FRAMEWORK_NAMES = {
    "pci-dss": "PCI DSS",
    "iso27001": "ISO/IEC 27001",
    "iso-27001": "ISO/IEC 27001",
    "nist-ssdf": "NIST SSDF",
    "nist-800-53": "NIST SP 800-53",
    "owasp-asvs": "OWASP ASVS",
    "cwe-top25": "CWE Top 25",
    "rbi": "RBI Cyber Security Framework",
    "rbi-itgrca": "RBI IT Governance Master Direction",
    "sebi": "SEBI CSCRF",
    "cert-in": "CERT-In",
    "dpdp": "DPDP Act 2023",
    "gdpr": "GDPR",
    "hipaa": "HIPAA",
    "soc2": "SOC 2 Trust Services Criteria",
    "cis-controls": "CIS Controls",
    "dora": "DORA",
    "nis2": "NIS2 Directive",
    "mas-trm": "MAS TRM Guidelines",
    "nydfs": "NYDFS 23 NYCRR 500",
    "owasp-api-top10": "OWASP API Security Top 10",
    "owasp-masvs": "OWASP MASVS",
    "owasp-mobile-top10": "OWASP Mobile Top 10",
    "owasp-cicd-top10": "OWASP Top 10 CI/CD Security Risks",
    "owasp-llm-top10": "OWASP Top 10 for LLM Applications",
    "owasp-bla-top10": "OWASP Top 10 for Business Logic Abuse",
    "owasp-wstg": "OWASP Web Security Testing Guide",
    "owasp-proactive-controls": "OWASP Top 10 Proactive Controls",
    "sei-cert": "SEI CERT Coding Standards",
    "cwe-1400": "CWE Comprehensive Categorization",
    "cwe-kev-top10": "CWE Top 10 KEV Weaknesses",
    "opencre": "OWASP OpenCRE",
}
SEVERITY_COLOURS = {
    "critical": "#7a1fa2",
    "high": "#c62828",
    "medium": "#ef6c00",
    "low": "#f9a825",
    "info": "#1565c0",
}
_LANE = {
    "critical": ("P1", "Immediate", "within 7 days"),
    "high": ("P2", "Short term", "within 30 days"),
    "medium": ("P3", "Medium term", "within 90 days"),
    "low": ("P4", "Planned", "next release cycle"),
    "info": ("P5", "Opportunistic", "as part of routine hardening"),
}


def risk_band(score: int) -> RiskBand:
    """The band of a likelihood times impact product on the five-by-five matrix."""
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    if score >= 3:
        return "low"
    return "info"


def _first(refs: Iterable[TaxonomyRef], schemes: frozenset[str]) -> TaxonomyRef | None:
    for ref in refs:
        if ref.scheme in schemes:
            return ref
    return None


def _score(value: Any) -> float | None:
    try:
        return None if value is None else round(float(value), 1)
    except (TypeError, ValueError):
        return None


class RatingDetails(KavachModel):
    """Rating fields read from the finding or its taxonomy references, all optional."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    cvss4_vector: str | None = None
    cvss4_score: float | None = None
    cvss31_vector: str | None = None
    cvss31_score: float | None = None
    epss: float | None = None
    kev: bool | None = None
    lev: float | None = None
    ssvc_decision: str | None = None
    cvss4_nomenclature: str | None = None
    owasp_overall: str | None = None
    owasp_likelihood_band: str | None = None
    owasp_impact_band: str | None = None
    matrix_label: str | None = None
    top25_rank: int | None = None
    severity_source: str | None = None
    adjustments: tuple[str, ...] = ()

    @classmethod
    def from_finding(cls, finding: Finding) -> "RatingDetails":
        """The rating fields of ``finding`` that the report prints."""
        refs = (*finding.taxonomy, *finding.compliance)
        v4 = finding.cvss4_vector
        s4 = finding.cvss4_score
        if v4 is None and (ref := _first(refs, _CVSS4_SCHEMES)) is not None:
            v4, s4 = ref.id if ref.id.startswith("CVSS:") else ref.title, _score(ref.title)
        v31 = getattr(finding, "cvss31_vector", None)
        s31 = _score(getattr(finding, "cvss31_score", None))
        if v31 is None and (ref := _first(refs, _CVSS31_SCHEMES)) is not None:
            v31 = ref.id if ref.id.startswith("CVSS:") else ref.title
            s31 = _score(ref.title) if ref.id.startswith("CVSS:") else _score(ref.id)
        risk = getattr(finding, "risk", None)
        exploit = StoredDetails.from_finding(finding)
        return cls(
            cvss4_nomenclature=getattr(risk, "cvss4_nomenclature", None),
            owasp_overall=getattr(risk, "owasp_overall", None),
            owasp_likelihood_band=getattr(risk, "owasp_likelihood_band", None),
            owasp_impact_band=getattr(risk, "owasp_impact_band", None),
            matrix_label=getattr(risk, "matrix_label", None),
            top25_rank=getattr(risk, "top25_rank", None),
            severity_source=getattr(risk, "severity_source", None),
            adjustments=tuple(getattr(risk, "adjustments", ()) or ()),
            cvss4_vector=v4,
            cvss4_score=s4,
            cvss31_vector=v31,
            cvss31_score=s31,
            epss=exploit.epss,
            kev=exploit.kev,
            lev=exploit.lev,
            ssvc_decision=exploit.ssvc_decision,
        )

    @property
    def exploitation(self) -> str:
        """What is known about the exploitation of a dependency's CVEs, empty when nothing is."""
        parts: list[str] = []
        if self.kev is not None:
            parts.append("listed in CISA KEV" if self.kev else "not listed in CISA KEV")
        if self.epss is not None:
            parts.append(f"EPSS {self.epss:.2%}")
        if self.lev is not None:
            parts.append(f"LEV {self.lev:.2%}")
        if self.ssvc_decision is not None:
            parts.append(f"SSVC {self.ssvc_decision.replace('_star', '*')}")
        return ", ".join(parts)


class ComplianceItem(KavachModel):
    """One clause a finding is evidence against."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    framework: str
    clause: str | None
    """The clause id; None when the mapping is a draft, which is shown by its title."""
    title: str | None = None
    derived: bool = False

    @property
    def label(self) -> str:
        """The framework and the clause id, or the title of a draft mapping."""
        return (
            f"{self.framework} {self.clause}" if self.clause else f"{self.framework}: {self.title}"
        )


class EvidenceLine(KavachModel):
    """One numbered, masked line of a snippet."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    number: int
    text: str
    marked: bool = False


class EvidenceView(KavachModel):
    """A snippet with secrets masked, ready for any renderer."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    path: str
    language: str
    start_line: int
    end_line: int
    role: str = "primary"
    caption: str | None = None
    lines: tuple[EvidenceLine, ...] = ()
    masked_values: int = 0
    masked_at_source: bool = False
    clipped: bool = False

    @property
    def text(self) -> str:
        """The snippet as plain text without line numbers."""
        return "\n".join(line.text for line in self.lines)


class FlowStep(KavachModel):
    """One row of the data-flow trace table."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    index: int
    role: str
    path: str
    line: int
    symbol: str | None = None
    note: str | None = None


DISCOVERY_NOTE: Final = (
    "No deterministic evidence supports these; they are not findings and each needs a manual "
    "check. Verified means that the model stood by the issue when it was asked about it alone, or, "
    "for a route the access-control analysis could not settle, that the analysis found the same."
)
_VERIFICATION_WORDS: Final[dict[Verification, str]] = {
    "confirmed": "model-suggested, verified by a second question to the model",
    "not_confirmed": "model-suggested, unverified: a second question did not confirm it",
    "not_checked": "model-suggested, unverified",
}


_ROUTE_WORDS: Final[dict[Verification, str]] = {
    "confirmed": "model-suggested, and the access-control analysis found the same",
    "not_confirmed": "model-suggested, unverified: the access-control analysis could not tell",
    "not_checked": "model-suggested, unverified",
}


class DiscoveryView(KavachModel):
    """An issue the model suggested that no rule reported: unconfirmed and reported apart."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    near: str  # the report id of the finding whose slice it came from; empty when there was none
    title: str
    reason: str = ""
    cwe: int
    path: str
    line: int
    task: str = "discover"
    verification: Verification = "not_checked"

    @property
    def status(self) -> str:
        """Whether anything but the first answer supports the issue, in words."""
        words = _ROUTE_WORDS if self.task == "authz" else _VERIFICATION_WORDS
        return words[self.verification]

    @property
    def source(self) -> str:
        """Which review suggested it, in words."""
        return "authorisation review" if self.task == "authz" else "discovery"

    @classmethod
    def all_of(cls, finding: Finding, report_id: str) -> tuple["DiscoveryView", ...]:
        """The discoveries recorded on ``finding``'s reviews."""
        return tuple(
            cls.of(item, report_id)
            for review in finding.provenance.llm_reviews
            for item in review.discovered
        )

    @classmethod
    def of(cls, item: ModelDiscovery, near: str = "") -> "DiscoveryView":
        """``item`` as the report shows it, masked like other model text."""
        return cls(
            near=near,
            title=mask_text(item.title),
            reason=mask_text(item.reason),
            cwe=item.cwe,
            path=str(item.location.path),
            line=item.location.start_line,
            task=item.task,
            verification=item.verification,
        )


def discoveries_dropped(findings: Iterable[Finding], results: DiscoveryResults) -> int:
    """The suggestions left out because their line, route or a name was not in what it saw."""
    beside = sum(
        review.check.discoveries_dropped
        for finding in findings
        for review in finding.provenance.llm_reviews
        if review.check is not None
    )
    return beside + results.dropped


def dropped_sentence(count: int) -> str:
    """How many suggestions were left out, as a sentence; empty when none was."""
    if not count:
        return ""
    these = "1 further suggestion was" if count == 1 else f"{count} further suggestions were"
    return f"{these} left out: the line, route or a name was not in what the model was shown."


# What a model asked for, as the start of a sentence part: "the callers of `load_account`".
_NEED_WORDS: Final = {
    ContextKind.CALLEE_BODY: "the body of",
    ContextKind.CALLER: "the callers of",
    ContextKind.TYPE_DEFINITION: "the definition of",
    ContextKind.CONFIG_VALUE: "the configured value of",
    ContextKind.OTHER: "more code for",
}


class JudgeView(KavachModel):
    """One of several models that judged the finding, in words."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    provider: str
    model: str
    decision: str  # what it decided, or why it gave no answer
    reasoning: str = ""  # empty for the model whose reasoning the verdict shows
    ledger_seq: int | None = None


class VerdictView(KavachModel):
    """The model's review of the finding, restored to real names."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    provider: str
    model: str
    task: str
    level: str
    is_vulnerable: bool | None
    confidence: str
    reasoning: str = ""
    exploit_preconditions: tuple[str, ...] = ()
    ledger_seq: int | None = None
    from_cache: bool = False
    context_rounds: int = 0
    votes: str = Field(
        default="", description="How the answers voted, in words; empty for a single plain answer."
    )
    needs: tuple[str, ...] = Field(
        default=(), description="What an undecided model still needed to see, in words."
    )
    injection: str = Field(
        default="",
        description="That the code addressed the model, and what followed, in words; else empty.",
    )
    evidence: str = Field(
        default="", description="What this machine could confirm of the answer, in words."
    )
    rationale: str = Field(
        default="", description="``supported``, ``unsupported`` or ``not_checked``; else empty."
    )
    example_check: str = Field(
        default="", description="What the reporting rule says about the corrected code, in words."
    )

    judges: tuple[JudgeView, ...] = Field(
        default=(), description="Each model that judged the finding, when several were asked."
    )
    disagreement: bool = Field(
        default=False, description="One model calls it vulnerable and another one does not."
    )

    @property
    def undecided(self) -> bool:
        """Whether the model answered without reaching a verdict."""
        return self.is_vulnerable is None

    @property
    def origin(self) -> str:
        """Which request the answer belongs to, as a phrase; empty when nothing was recorded."""
        if self.from_cache:
            return "answered from cache, nothing sent"
        return "" if self.ledger_seq is None else f"ledger entry #{self.ledger_seq}"

    @property
    def label(self) -> str:
        """The verdict in words; an answer without one asks for a person."""
        if self.is_vulnerable is True:
            return "Confirmed vulnerable"
        if self.is_vulnerable is False:
            return "Assessed not vulnerable"
        return "Undecided, needs human review"


class AuditView(KavachModel):
    """The IIA-style condition, criteria, cause, consequence and corrective action."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    criteria: str
    condition: str
    cause: str
    consequence: str
    corrective_action: str


class FindingView(KavachModel):
    """Everything the detailed-findings section prints about one finding."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    report_id: str
    finding_id: str
    fingerprint: str
    # The file from the project root and the names older versions used, for the retest report.
    fingerprint_path: str | None = None
    earlier_fingerprints: tuple[str, ...] = ()
    title: str
    severity: str
    severity_rank: int
    confidence: str
    status: str
    kind: str = "vulnerability"
    language: str = "unknown"
    cwe: tuple[int, ...] = ()
    cwe_names: tuple[str, ...] = ()
    cwe_top25: bool = False
    cwe_notes: tuple[str, ...] = ()
    """What MITRE's mapping guidance changed about the weaknesses named for the finding."""
    owasp: tuple[ComplianceItem, ...] = ()
    asvs: tuple[str, ...] = ()
    capec: tuple[str, ...] = ()
    compliance: tuple[ComplianceItem, ...] = ()
    rating: RatingDetails = Field(default_factory=RatingDetails)
    likelihood: int = 3
    likelihood_rationale: str = ""
    impact_level: int = 3
    risk_score: int = 9
    risk_band: RiskBand = "medium"
    locations: tuple[str, ...] = ()
    primary_path: str = ""
    primary_line: int = 1
    symbol: str | None = None
    evidence: tuple[EvidenceView, ...] = ()
    flow: tuple[FlowStep, ...] = ()
    verdict: VerdictView | None = None
    description: str
    impact: str
    remediation_short_term: str
    remediation_long_term: str
    remediation_effort: str = "medium"
    secure_example: str = ""
    secure_example_language: str = ""
    # The client's business impact, from the local asset profile; never sent to a model.
    business_impact: str = ""
    priority: str = "P3"
    lane: str = "Medium term"
    lane_window: str = "within 90 days"
    references: tuple[tuple[str, str | None], ...] = ()
    engine: str = ""
    rule_id: str = ""
    detected_by: tuple[str, ...] = ()
    origin: str = "deterministic"
    audit: AuditView | None = None
    first_seen_scan_id: str | None = None
    # What a change scan says of it, and the suppression or baseline entry that names it.
    change: str | None = None
    change_label: str | None = None
    decision: DecisionView | None = None
    # What a gate rule or a team decision makes of it; absent when its severity alone decides.
    gate_mode: str | None = None
    gate_label: str | None = None

    @property
    def colour(self) -> str:
        """The severity colour used by every format."""
        return SEVERITY_COLOURS.get(self.severity, "#455a64")

    @property
    def cwe_label(self) -> str:
        """``CWE-89 SQL Injection`` or ``n/a``."""
        if not self.cwe:
            return "n/a"
        return ", ".join(f"CWE-{c}" for c in self.cwe)

    @property
    def owasp_label(self) -> str:
        """``A03:2021 Injection`` or ``n/a``."""
        return ", ".join(f"{o.clause} {o.title or ''}".strip() for o in self.owasp) or "n/a"

    @property
    def location_label(self) -> str:
        """``path:line``."""
        return f"{self.primary_path}:{self.primary_line}"

    @classmethod
    def from_finding(
        cls,
        finding: Finding,
        *,
        report_id: str,
        context_lines: int | None = None,
        include_secure_example: bool = True,
        business_impact: str = "",
        frameworks: Collection[str] | None = None,
    ) -> "FindingView":
        """The view of ``finding``; ``business_impact`` comes from the local asset profile.

        ``frameworks`` is the ``reporting.compliance`` selection; None means its default.
        """
        entry = lookup(tuple(finding.cwe))
        rating = RatingDetails.from_finding(finding)
        known = weakness(tuple(finding.cwe))
        owasp = _owasp(finding, known)
        asvs = _scheme_ids(finding, _ASVS_SCHEMES) or (known.asvs if known else ())
        capec = _scheme_ids(finding, _CAPEC_SCHEMES) or tuple(
            f"CAPEC-{number}" for number in (known.capec[:MAX_CAPEC] if known else ())
        )
        compliance = _compliance(finding, frameworks)
        likelihood = finding.likelihood.level
        impact_level = finding.impact.level
        score = likelihood * impact_level
        primary = finding.primary_location
        engine = finding.provenance.engines[0] if finding.provenance.engines else None
        severity = finding.severity.value
        priority, lane, window = _LANE.get(severity, _LANE["medium"])
        verdict = _verdict(finding)
        description = mask_text(finding.description.strip()) or entry.description
        if description.strip() == finding.title.strip():
            description = f"{finding.title.rstrip('.')}. {entry.description}"
        narrative = finding.impact.narrative.strip()
        placeholder = _offline_review_only(finding)
        if narrative.startswith("CVSS v4.0") or placeholder:
            # The rate stage's fallback is a rating summary, which the facts grid already shows;
            # the offline mock provider's impact text is a placeholder, not an assessment.
            narrative = ""
        impact = mask_text(narrative) or entry.impact
        if placeholder:
            short, long_ = entry.short_term, entry.long_term
        else:
            short, long_ = _remediation(finding, entry)
        evidence = tuple(_evidence(item, context_lines) for item in finding.evidence)
        flow = build_flow_table(finding)
        template = template_for(tuple(finding.cwe)) if include_secure_example else None
        title = mask_text(finding.title)
        return cls(
            report_id=report_id,
            finding_id=str(finding.id),
            fingerprint=finding.fingerprint,
            fingerprint_path=finding.fingerprint_path,
            earlier_fingerprints=finding.earlier_fingerprints,
            title=title,
            severity=severity,
            severity_rank=finding.severity.rank,
            confidence=finding.confidence.value,
            status=finding.status.value,
            kind=finding.kind.value,
            language=finding.language.value,
            cwe=tuple(finding.cwe),
            cwe_names=tuple(cwe_name(c) for c in finding.cwe),
            cwe_notes=_cwe_notes(StoredDetails.from_finding(finding)),
            cwe_top25=(
                any(ref.scheme == "cwe-top25" for ref in finding.taxonomy)
                if finding.taxonomy
                else in_top25(tuple(finding.cwe))
            ),
            owasp=owasp,
            asvs=tuple(asvs),
            capec=tuple(capec),
            compliance=compliance,
            rating=rating,
            likelihood=likelihood,
            likelihood_rationale=mask_text(finding.likelihood.rationale),
            impact_level=impact_level,
            risk_score=score,
            risk_band=risk_band(score),
            locations=tuple(
                f"{loc.path}:{loc.start_line}"
                + (f"-{loc.end_line}" if loc.end_line != loc.start_line else "")
                for loc in finding.locations
            ),
            primary_path=primary.path,
            primary_line=primary.start_line,
            symbol=primary.symbol,
            evidence=evidence,
            flow=flow,
            verdict=verdict,
            description=description,
            impact=impact,
            remediation_short_term=short,
            remediation_long_term=long_,
            remediation_effort=entry.effort,
            secure_example=template.secure_example if template else "",
            secure_example_language=template.language if template else "",
            business_impact=business_impact,
            priority=priority,
            lane=lane,
            lane_window=window,
            references=_references(finding, entry),
            engine=engine.engine if engine else "",
            rule_id=engine.rule_id if engine else "",
            detected_by=tuple(
                sorted({f"{e.engine}:{e.rule_id}" for e in finding.provenance.engines})
            ),
            origin=finding.provenance.origin.value,
            audit=AuditView(
                criteria=_criteria(owasp, asvs, finding),
                condition=f"{title} ({primary.path}:{primary.start_line})",
                cause=entry.description,
                consequence=impact,
                corrective_action=short,
            ),
            first_seen_scan_id=(
                str(finding.first_seen_scan_id) if finding.first_seen_scan_id else None
            ),
            change=finding.change.value if finding.change else None,
            change_label=change_label(finding.change),
            decision=DecisionView.of(finding.decision) if finding.decision else None,
            gate_mode=finding.gate.mode.value if finding.gate else None,
            gate_label=gate_label(finding.gate),
        )


def _scheme_ids(finding: Finding, schemes: frozenset[str]) -> tuple[str, ...]:
    refs = (*finding.taxonomy, *finding.compliance)
    return tuple(dict.fromkeys(ref.id for ref in refs if ref.scheme in schemes))


def _owasp_clause(ref: TaxonomyRef) -> str:
    """The category with its edition, without which the letter and number mean nothing."""
    return ref.id if ":" in ref.id or not ref.version else f"{ref.id}:{ref.version}"


def _cwe_notes(rating: StoredDetails) -> tuple[str, ...]:
    """A sentence for each weakness that was replaced, or kept although it is too vague."""
    who = {"engine": "The scanner", "rule": "The rule", "model": "The model"}
    notes = []
    for item in rating.cwe_mapping:
        if item.used == item.cwe and item.usage in MAPPABLE:
            continue
        known = {
            "discouraged": "discouraged by MITRE for naming a weakness",
            "prohibited": "not meant by MITRE for naming a weakness",
            "unknown": "not in the CWE List",
        }.get(item.usage, "a broader entry")
        note = f"{who[item.origin]} named {format_cwe(item.cwe)}, which is {known}"
        if item.used is None:
            note += "; it was left out."
        elif item.used != item.cwe:
            note += f"; {format_cwe(item.used)} is recorded instead."
        elif item.suggested:
            narrower = ", ".join(format_cwe(cwe) for cwe in item.suggested)
            note += f"; check which of {narrower} applies."
        else:
            note += "."
        notes.append(note)
    return tuple(notes)


def _owasp(finding: Finding, known: Weakness | None) -> tuple[ComplianceItem, ...]:
    if finding.owasp:
        return tuple(
            ComplianceItem(
                framework="OWASP Top 10",
                clause=ref.id,
                title=ref.title or getattr(owasp_category(ref.id, ref.version), "title", None),
                derived=getattr(ref, "basis", None) == "derived",
            )
            for ref in finding.owasp
        )
    base = load_knowledge_base()
    if base is not None and known is not None and known.owasp:
        return (
            ComplianceItem(
                framework="OWASP Top 10",
                clause=f"{known.owasp}:{base.owasp_version}",
                title=base.owasp[known.owasp].title,
                derived=known.owasp_basis == "derived",
            ),
        )
    return ()


def _compliance(finding: Finding, frameworks: Collection[str] | None) -> tuple[ComplianceItem, ...]:
    lists = standard_schemes()
    listed = (ref for ref in finding.taxonomy if ref.scheme in lists)
    return tuple(
        ComplianceItem(
            framework=_FRAMEWORK_NAMES.get(item.framework, item.framework.upper())
            + (f" {item.version}" if item.version else ""),
            clause=item.clause,
            title=item.title,
            derived=item.derived,
        )
        for item in shown_clauses((*compliance_refs(finding), *listed), frameworks)
    )


OFFLINE_PROVIDERS: Final = frozenset({"mock"})


def _offline_review_only(finding: Finding) -> bool:
    """Whether every model review of ``finding`` came from the offline mock provider.

    Its impact and remediation text are placeholders, so the report uses the library's instead.
    """
    reviews = finding.provenance.llm_reviews
    return bool(reviews) and all(review.provider in OFFLINE_PROVIDERS for review in reviews)


def _remediation(finding: Finding, entry: CweEntry) -> tuple[str, str]:
    own = mask_text(finding.remediation.strip())
    if own:
        return own, entry.long_term
    return entry.short_term, entry.long_term


def _references(finding: Finding, entry: CweEntry) -> tuple[tuple[str, str | None], ...]:
    refs: dict[str, str | None] = {ref.title: ref.url for ref in finding.references}
    for cwe in finding.cwe:
        refs.setdefault(f"MITRE CWE-{cwe}: {cwe_name(cwe)}", cwe_url(cwe))
    if entry.cheat_sheet:
        refs.setdefault("OWASP Cheat Sheet Series", entry.cheat_sheet)
    for ref in finding.owasp:
        if (category := owasp_category(ref.id, ref.version)) is not None:
            refs.setdefault(
                f"OWASP Top 10 {_owasp_clause(ref)} {category.title}", ref.url or category.url
            )
    unique: dict[str, tuple[str, str | None]] = {}
    for title, url in refs.items():
        key = (url or title).rstrip("/").lower()
        unique.setdefault(key, (title, url))
    return tuple(unique.values())


def _verdict(finding: Finding) -> VerdictView | None:
    reviews = finding.provenance.llm_reviews
    if not reviews:
        return None
    review = reviews[-1]
    return VerdictView(
        provider=review.provider,
        model=review.model,
        task=review.task,
        level=review.level.value,
        is_vulnerable=review.is_vulnerable,
        confidence=review.confidence.value,
        reasoning=mask_text(review.reasoning),
        exploit_preconditions=tuple(mask_text(p) for p in review.exploit_preconditions),
        ledger_seq=review.ledger_seq,
        from_cache=review.from_cache,
        context_rounds=review.context_rounds,
        votes=_votes(review.consensus),
        judges=_judges(review),
        disagreement=review.consensus is not None and review.consensus.disagreement,
        needs=_needs(review),
        injection=_injection(review),
        evidence=review.check.rationale_text if review.check is not None else "",
        rationale=review.check.rationale if review.check is not None else "",
        example_check=review.check.example_text if review.check is not None else "",
    )


_SECOND_LOOK_WORDS: Final = {
    "agreed": "a second look from the other side agreed",
    "disagreed": "a second look from the other side disagreed",
    "undecided": "a second look from the other side reached no verdict",
    "unsupported": "a second look repeated the dismissal but cited no line that supports it",
    "unanswered": "a second look was wanted, but a limit or a failed request left it out",
}


_NOT_ANSWERED: Final = {
    "blocked": "not answered: the egress guard refused the request",
    "not_released": "not asked: the exposure budget of this provider had no room",
    "not_asked": "not asked: its adapter or its key is not usable",
    "over_budget": "not answered: a limit of llm.budget was reached",
    "refused": "not answered: the model declined",
    "dry_run": "not asked: nothing was sent",
}


def _judges(review: LLMReviewRef) -> tuple[JudgeView, ...]:
    """What each of several models decided, and the words of those not shown above."""
    if review.consensus is None:
        return ()
    said = {each.provider: each for each in review.others}
    words = {True: "vulnerable", False: "not vulnerable", None: "undecided"}
    found = []
    for each in review.consensus.models:
        decision = _NOT_ANSWERED.get(each.failure or "", "no usable answer")
        if each.answered:
            decision = words[each.is_vulnerable]
            if each.is_vulnerable is not None and each.confidence is not None:
                decision += f", {each.confidence.value} confidence"
        other = said.get(each.provider)
        found.append(
            JudgeView(
                provider=each.provider,
                model=each.model,
                decision=decision,
                reasoning="" if other is None else mask_text(other.reasoning),
                ledger_seq=review.ledger_seq if other is None else other.ledger_seq,
            )
        )
    return tuple(found)


def _injection(review: LLMReviewRef) -> str:
    """The warning beside an answer that text in the code may have steered."""
    if not review.injection_suspected:
        return ""
    text = "the code that was sent holds text that addresses the model, or hidden characters"
    if review.steered_dismissal:
        text += (
            ". The model called this not vulnerable; that was set aside and does not lower the "
            "finding's rank"
        )
    return text


def _votes(consensus: ConsensusSummary | None) -> str:
    """How the answers voted, for a reader: "2 of 3 runs call it vulnerable; ..."."""
    if consensus is None:
        return ""
    parts: list[str] = []
    if consensus.models:  # each model is named with what it decided (``_judges``)
        asked, answered = len(consensus.models), sum(each.answered for each in consensus.models)
        parts.append(f"{answered} of {asked} models answered")
        if consensus.disagreement:
            parts.append("they contradict each other, so a person has to decide")
        return "; ".join(parts)
    if consensus.samples > 1:
        counts = (
            (consensus.votes_vulnerable, "vulnerable"),
            (consensus.votes_safe, "not vulnerable"),
        )
        said = [f"{count} of {consensus.samples} runs: {word}" for count, word in counts if count]
        if consensus.abstained:
            said.append(f"{consensus.abstained} of {consensus.samples} runs: no verdict")
        parts.append(", ".join(said))
    if consensus.second_look is not None:
        parts.append(_SECOND_LOOK_WORDS[consensus.second_look])
    return "; ".join(parts)


def _needs(review: LLMReviewRef) -> tuple[str, ...]:
    """What an undecided model asked for: code at L1 to L3, facts at L4."""
    code = [
        f"{_NEED_WORDS[item.kind]} {item.symbol}" + (f": {item.reason}" if item.reason else "")
        for item in review.context_requests
    ]
    facts = [f"the fact {kind.replace('_', ' ')}" for kind in review.missing_facts]
    return tuple(mask_text(text) for text in (*code, *facts))


def _evidence(item: Any, context_lines: int | None) -> EvidenceView:
    location = item.location
    lines = list(item.lines)
    if context_lines is not None:
        first = location.start_line - context_lines
        last = location.end_line + context_lines
        kept = [line for line in lines if first <= line.number <= last]
        lines = kept or lines
    raw = [line.text.expose() for line in lines]
    masked, count = mask_lines(raw, path=location.path, language=item.language.value)
    return EvidenceView(
        path=location.path,
        language=item.language.value,
        start_line=location.start_line,
        end_line=location.end_line,
        role=item.role.value,
        caption=mask_text(item.caption) if item.caption else None,
        lines=tuple(
            EvidenceLine(
                number=line.number,
                text=text,
                marked=location.start_line <= line.number <= location.end_line,
            )
            for line, text in zip(lines, masked, strict=True)
        ),
        masked_values=count,
        masked_at_source=item.masked,
        clipped=item.clipped,
    )


def build_flow_table(finding: Finding) -> tuple[FlowStep, ...]:
    """The taint path as numbered rows in path order; empty when the finding has no path."""
    if finding.taint_path is None:
        return ()
    return tuple(
        FlowStep(
            index=index,
            role=step.role.value,
            path=step.location.path,
            line=step.location.start_line,
            symbol=step.location.symbol,
            note=mask_text(step.note) if step.note else None,
        )
        for index, step in enumerate(finding.taint_path.steps, start=1)
    )


def _criteria(owasp: tuple[ComplianceItem, ...], asvs: tuple[str, ...], finding: Finding) -> str:
    parts = [f"OWASP Top 10 {o.clause} {o.title or ''}".strip() for o in owasp]
    parts.extend(f"OWASP ASVS {item}" for item in asvs[:2])
    parts.extend(f"CWE-{c}" for c in finding.cwe)
    return "; ".join(parts) or "Secure coding practice"


def severity_order() -> tuple[str, ...]:
    """Severity values, most severe first."""
    return tuple(item.value for item in sorted(Severity, key=lambda s: -s.rank))


def build_summary_table(views: Iterable["FindingView"]) -> tuple[tuple[str, str, str, str], ...]:
    """One ``(report id, severity, title, location)`` row per view, most severe first."""
    ordered = sorted(views, key=lambda v: (-v.severity_rank, v.report_id))
    return tuple((v.report_id, v.severity, v.title, v.location_label) for v in ordered)


def severity_series(views: Iterable["FindingView"]) -> tuple[tuple[str, int], ...]:
    """``(severity, count)`` for every severity, most severe first, including zeros."""
    counts: dict[str, int] = {}
    for view in views:
        counts[view.severity] = counts.get(view.severity, 0) + 1
    return tuple((name, counts.get(name, 0)) for name in severity_order())
