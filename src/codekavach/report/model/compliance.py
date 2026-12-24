"""Which compliance clauses a finding shows: the selected frameworks, drafts without a clause id.

Owning epic: E30. A finding stores its mapping to every framework of ``data/compliance``. What the
client sees is decided here, once, for the reports of every format and the dashboard:

* only the frameworks selected in ``reporting.compliance`` are shown;
* a framework whose table is still marked ``review: draft`` is shown by title with
  ``(draft mapping)`` and never with a clause id, because an unreviewed clause must not be cited.

The compliance annex (``report.model.annex``) follows the same two rules row by row.
"""

from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from typing import Final

from codekavach.core.models.finding import Finding
from codekavach.core.models.taxonomy import TaxonomyRef
from codekavach.risk.taxonomy.loader import (
    NEWEST,
    Editions,
    KnowledgeBase,
    load_knowledge_base,
)
from codekavach.risk.taxonomy.mapper import CATEGORY_SCHEME, StandardsAnnotator

DEFAULT_FRAMEWORKS: Final = ("owasp-top10", "cwe-top25", "pci-dss", "iso27001", "nist-ssdf")
"""The default of ``reporting.compliance``, used when the caller names no frameworks."""

DRAFT_SUFFIX: Final = "(draft mapping)"


def editions_of(findings: Iterable[Finding], otherwise: Editions = NEWEST) -> Editions:
    """The editions of the yearly lists the findings were mapped to, else ``otherwise``.

    A report on an earlier scan keeps the edition of that scan: "#3" of one year's CWE Top 25 is
    another weakness in the next year's.
    """
    owasp, top25 = Counter[str](), Counter[str]()
    for finding in findings:
        owasp.update(ref.version for ref in finding.owasp if ref.version)
        top25.update(
            ref.version for ref in finding.taxonomy if ref.scheme == "cwe-top25" and ref.version
        )
    return Editions(
        max(owasp, key=lambda year: (owasp[year], year), default=otherwise.owasp_top10),
        max(top25, key=lambda year: (top25[year], year), default=otherwise.cwe_top25),
    )


@dataclass(frozen=True, slots=True)
class Clause:
    """One clause as the client sees it."""

    framework: str
    """The framework key, as in ``reporting.compliance``."""
    clause: str | None
    """The clause id; None for a draft mapping."""
    title: str | None
    version: str | None
    derived: bool
    draft: bool


def _is_draft(scheme: str, base: KnowledgeBase | None) -> bool:
    """Whether the mapping of ``scheme`` awaits review; without the tables, nothing says it has."""
    if base is None:
        return True
    framework = base.frameworks.get(scheme)
    return framework is not None and framework.review == "draft"


def shown_clauses(
    refs: Iterable[TaxonomyRef], frameworks: Collection[str] | None = None
) -> tuple[Clause, ...]:
    """The clauses of ``refs`` to show when ``frameworks`` are selected, in order, once each."""
    selected = {str(key) for key in (DEFAULT_FRAMEWORKS if frameworks is None else frameworks)}
    base = load_knowledge_base()
    shown: dict[tuple[str, str], Clause] = {}
    for ref in refs:
        if ref.scheme not in selected:
            continue
        draft = _is_draft(ref.scheme, base)
        title = f"{ref.title or 'Clause title not recorded'} {DRAFT_SUFFIX}" if draft else ref.title
        clause = Clause(
            framework=ref.scheme,
            clause=None if draft else ref.id,
            title=title,
            version=ref.version,
            derived=ref.basis == "derived",
            draft=draft,
        )
        shown.setdefault((ref.scheme, clause.clause or title or ""), clause)
    return tuple(shown.values())


def standard_schemes() -> frozenset[str]:
    """The lists of weaknesses a report can print with a finding beside the compliance clauses."""
    base = load_knowledge_base()
    return frozenset() if base is None else frozenset({*base.standards, CATEGORY_SCHEME})


def compliance_refs(finding: Finding) -> tuple[TaxonomyRef, ...]:
    """The finding's own mapping, or the knowledge base's for its CWEs when it carries none."""
    if finding.compliance:
        return finding.compliance
    base = load_knowledge_base()
    if base is None:
        return ()
    return StandardsAnnotator(base).annotations(tuple(finding.cwe)).compliance
