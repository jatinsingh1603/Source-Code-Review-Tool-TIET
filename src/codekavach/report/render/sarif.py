"""SARIF 2.1.0 for GitHub code scanning, DefectDojo and IDEs.

Owning epic: E31 (E31-03).

SARIF carries restored client code and identifiers, so it is a client-environment artefact: it
is written to the client's disk and never passed to ``codekavach.llm``. One rule is emitted per
distinct rule id, in first-appearance order so ``ruleIndex`` is stable for a given finding
order; results reference the CWE and OWASP taxonomies through ``taxa``, carry
``partialFingerprints["codekavachFingerprint/v1"]`` and GitHub's ``security-severity``, keep a
suppressed finding with a ``suppressions`` entry instead of dropping it, and respect GitHub's
result and upload-size limits (see :func:`build_sarif`).
"""

import gzip
import json
import re
from pathlib import Path
from typing import Any, Final

from codekavach import __version__
from codekavach.config.models.reporting import ReportingSettings, SarifSettings
from codekavach.core.models.paths import path_uri
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.finding_view import FindingView
from codekavach.report.model.library import cwe_name, cwe_url, owasp_category
from codekavach.report.render.markdown import md_prose, write_text
from codekavach.report.render.theme import Theme
from codekavach.risk.taxonomy.loader import load_knowledge_base

SARIF_SCHEMA: Final = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI: Final = "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET"
MAX_SARIF_RESULTS: Final = 5_000
MAX_GZIP_BYTES: Final = 10 * 1024 * 1024
SRCROOT: Final = "%SRCROOT%"
_LEVEL: Final = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_SEVERITY_SCORE: Final = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}
_IMPORTANCE: Final = {"source": "essential", "sink": "essential", "sanitiser": "important"}
_SUPPRESSED: Final = frozenset({"false_positive", "accepted_risk", "suppressed"})
_VERSION: Final = re.compile(r"\A(\d+\.\d+\.\d+)(?:(a|b|rc)(\d+))?(?:\.dev(\d+))?")


def semantic_version(version: str) -> str | None:
    """The Python version ``0.2.0rc1`` or ``0.1.0.dev0`` in SemVer form, or ``None``."""
    found = _VERSION.fullmatch(version)
    if found is None:
        return None
    release, phase, number, dev = found.groups()
    marks = [f"{phase}.{number}"] if phase else []
    if dev is not None:
        marks.append(f"dev.{dev}")
    return f"{release}-{'.'.join(marks)}" if marks else release


def _rule_id(view: FindingView) -> str:
    return view.rule_id or (f"CWE-{view.cwe[0]}" if view.cwe else "codekavach.finding")


def _security_severity(view: FindingView) -> str:
    score = view.rating.cvss4_score
    if score is None:
        score = view.rating.cvss31_score
    if score is None:
        score = _SEVERITY_SCORE.get(view.severity, 0.0)
    return f"{score:.1f}"


def _log(  # noqa: PLR0912, PLR0915 - one run, written part by part
    doc: ReportDocument,
    views: list[FindingView],
    *,
    full_descriptions: bool,
    help_text: bool,
    snippets: bool,
    limitations: list[str],
) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    cwes: dict[int, None] = {}
    owasp: dict[str, None] = {}
    for view in views:
        for c in view.cwe:
            cwes.setdefault(c)
        for item in view.owasp:
            if item.clause:
                owasp.setdefault(item.clause)
    cwe_index = {c: i for i, c in enumerate(sorted(cwes))}
    owasp_index = {o: i for i, o in enumerate(sorted(owasp))}
    results: list[dict[str, Any]] = []
    for view in views:
        rule_id = _rule_id(view)
        if rule_id not in rules:
            relationships = [
                {
                    "target": {
                        "id": f"CWE-{c}",
                        "index": cwe_index[c],
                        "toolComponent": {"name": "CWE", "index": 0},
                    },
                    "kinds": ["superset"],
                }
                for c in view.cwe
            ]
            rules[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]+", "", view.cwe_names[0].title())
                if view.cwe_names
                else "Finding",
                "shortDescription": {"text": view.title},
                "helpUri": cwe_url(view.cwe[0]) if view.cwe else INFORMATION_URI,
                "defaultConfiguration": {"level": _LEVEL.get(view.severity, "note")},
                "properties": {
                    "tags": sorted(
                        {"security", *(f"CWE-{c}" for c in view.cwe)}
                        | {f"OWASP-{o.clause}" for o in view.owasp}
                    ),
                    "security-severity": _security_severity(view),
                    "precision": {"high": "high", "medium": "medium"}.get(view.confidence, "low"),
                },
            }
            if full_descriptions:
                rules[rule_id]["fullDescription"] = {"text": view.description}
            if help_text:
                rules[rule_id]["help"] = {
                    "text": f"{view.remediation_short_term}\n\n{view.remediation_long_term}",
                    "markdown": f"**Fix now.** {md_prose(view.remediation_short_term)}\n\n"
                    f"**Prevent recurrence.** {md_prose(view.remediation_long_term)}",
                }
            if relationships:
                rules[rule_id]["relationships"] = relationships
        rule_index = list(rules).index(rule_id)
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": sarif_uri(view.primary_path), "uriBaseId": SRCROOT},
                "region": primary_region(view, snippets=snippets),
            }
        }
        if view.symbol:
            location["logicalLocations"] = [{"name": view.symbol, "kind": "function"}]
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_index,
            "level": _LEVEL.get(view.severity, "note"),
            "message": {"text": f"{view.report_id}: {view.title}"},
            "locations": [location],
            "partialFingerprints": {
                "codekavachFingerprint/v1": view.fingerprint,
                "codekavachReportId/v1": view.report_id,
            },
            "properties": {
                "report_id": view.report_id,
                "severity": view.severity,
                "security-severity": _security_severity(view),
                "confidence": view.confidence,
                "status": view.status,
                "likelihood": view.likelihood,
                "impact": view.impact_level,
                "risk_score": view.risk_score,
                "detected_by": list(view.detected_by),
                "privacy_level": doc.privacy_attestation.default_level
                if doc.privacy_attestation
                else str(doc.scan.privacy_level.value),
            },
        }
        props = result["properties"]
        if view.rating.cvss4_vector:
            props["cvss4_vector"] = view.rating.cvss4_vector
            props["cvss4_score"] = view.rating.cvss4_score
        if view.rating.cvss4_nomenclature:
            props["cvss4_nomenclature"] = view.rating.cvss4_nomenclature
        if view.rating.cvss31_vector:
            props["cvss31_vector"] = view.rating.cvss31_vector
        if view.rating.epss is not None:
            props["epss"] = view.rating.epss
        if view.rating.kev is not None:
            props["kev"] = view.rating.kev
        if view.rating.lev is not None:
            props["lev"] = view.rating.lev
        if view.rating.ssvc_decision is not None:
            props["ssvc_decision"] = view.rating.ssvc_decision
        if view.verdict:
            props["llm_provider"] = view.verdict.provider
            props["llm_model"] = view.verdict.model
            props["llm_is_vulnerable"] = view.verdict.is_vulnerable
            props["llm_verdict"] = view.verdict.label
            props["llm_injection_suspected"] = bool(view.verdict.injection)
            if view.verdict.votes:
                props["llm_votes"] = view.verdict.votes
            if view.verdict.judges:
                props["llm_disagreement"] = view.verdict.disagreement
                props["llm_judges"] = [
                    {"provider": each.provider, "model": each.model, "decision": each.decision}
                    for each in view.verdict.judges
                ]
            if view.verdict.rationale:
                props["llm_rationale"] = view.verdict.rationale
            if view.verdict.evidence:
                props["llm_evidence"] = view.verdict.evidence
            if view.verdict.example_check:
                props["llm_example_check"] = view.verdict.example_check
            if view.verdict.needs:
                props["llm_needs"] = list(view.verdict.needs)
        taxa = [
            {"id": f"CWE-{c}", "index": cwe_index[c], "toolComponent": {"name": "CWE", "index": 0}}
            for c in view.cwe
        ] + [
            {
                "id": o.clause,
                "index": owasp_index[o.clause],
                "toolComponent": {"name": "OWASP Top 10", "index": 1},
            }
            for o in view.owasp
            if o.clause
        ]
        if taxa:
            result["taxa"] = taxa
        if view.flow:
            result["codeFlows"] = [
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {
                                                "uri": sarif_uri(step.path),
                                                "uriBaseId": SRCROOT,
                                            },
                                            "region": {"startLine": max(step.line, 1)},
                                        },
                                        "message": {
                                            "text": f"{step.role}"
                                            + (f": {step.note}" if step.note else "")
                                        },
                                    },
                                    "nestingLevel": 0,
                                    "importance": _IMPORTANCE.get(step.role, "unimportant"),
                                }
                                for step in view.flow
                            ]
                        }
                    ]
                }
            ]
        if view.change:
            props["change"] = view.change
        if view.change and not doc.change.unknown:
            # SARIF asks for the state of every result or of none, and it has no word for unknown.
            result["baselineState"] = "unchanged" if view.change == "existing" else "new"
        if view.decision:
            props["decision"] = view.decision.model_dump(mode="json")
        if view.gate_mode:
            props["gate"] = {"mode": view.gate_mode, "reason": view.gate_label}
        if view.status in _SUPPRESSED:
            result["suppressions"] = [_suppression(view)]
        results.append(result)
    source_root = "Project root"
    if doc.scan.subdirectory is not None:
        source_root = f"The scanned directory, {doc.scan.subdirectory} below the project root"
    run_properties: dict[str, Any] = {
        "report_id": doc.report_id,
        "scan_id": str(doc.scan.id),
        "scan_reference": doc.scan_reference,
        "truncated": bool(limitations),
        "limitations": list(limitations),
    }
    # The commit and branch, never the remote URL: the ingest inventory keeps it local, and
    # versionControlProvenance cannot be written without one.
    if doc.change.asked:
        run_properties["change"] = doc.change.model_dump(mode="json")
    if doc.settled.shown:
        run_properties["suppressed_and_known"] = {
            "summary": list(doc.settled.sentences),
            "problems": list(doc.settled.problems),
        }
    if doc.scan.git_commit:
        run_properties["git_commit"] = doc.scan.git_commit
    if doc.scan.git_branch:
        run_properties["git_branch"] = doc.scan.git_branch
    if doc.scan.git_dirty is not None:
        run_properties["git_dirty"] = doc.scan.git_dirty
    base = load_knowledge_base()
    editions = {clause.partition(":")[2] for clause in owasp} or {doc.rating_method.owasp_edition}
    edition = editions.pop() if len(editions) == 1 else ""  # each taxon names its own edition
    version = doc.scan.codekavach_version or __version__
    semantic = semantic_version(version)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeKavach",
                        "version": version,
                        **({"semanticVersion": semantic} if semantic else {}),
                        "informationUri": INFORMATION_URI,
                        "rules": list(rules.values()),
                        "supportedTaxonomies": [
                            {"name": "CWE", "index": 0},
                            {"name": "OWASP Top 10", "index": 1},
                        ],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": text}}
                            for text in doc.coverage_gaps()
                        ],
                    }
                ],
                "taxonomies": [
                    {
                        "name": "CWE",
                        **({"version": base.catalogue_version} if base is not None else {}),
                        "organization": "MITRE",
                        "informationUri": "https://cwe.mitre.org/",
                        "shortDescription": {"text": "Common Weakness Enumeration"},
                        "taxa": [
                            {
                                "id": f"CWE-{c}",
                                "name": cwe_name(c),
                                "helpUri": cwe_url(c),
                            }
                            for c in sorted(cwes)
                        ],
                    },
                    {
                        "name": "OWASP Top 10",
                        **({"version": edition} if edition else {}),
                        "organization": "OWASP",
                        "informationUri": "https://owasp.org/www-project-top-ten/",
                        "shortDescription": {"text": "OWASP Top 10 Web Application Risks"},
                        "taxa": [
                            {"id": o, "name": known.title if known is not None else o}
                            for o, known in ((o, owasp_category(o)) for o in sorted(owasp))
                        ],
                    },
                ],
                "automationDetails": {"id": f"codekavach/{doc.scan.id}/"},
                "originalUriBaseIds": {SRCROOT: {"description": {"text": source_root}}},
                "results": results,
                "properties": run_properties,
            }
        ],
    }


def _suppression(view: FindingView) -> dict[str, Any]:
    """Why ``view`` is suppressed: the entry of the client, or the status a reviewer gave it.

    An entry without effect is no suppression; ``properties.decision`` holds it.
    """
    said = view.decision
    if said is None or not said.in_effect or view.status != "suppressed":
        words = (
            f"Status set to {view.status} by a reviewer or policy in CodeKavach; the finding is "
            "kept, not dropped"
        )
        return {"kind": "external", "status": "accepted", "justification": words}
    return {
        "kind": "inSource" if said.source == "inline" else "external",
        "status": "accepted",
        "justification": f"{said.why} (approved by: {said.who}; until: {said.until})",
    }


def sarif_uri(path: str) -> str:
    """A repository-relative URI with forward slashes, for POSIX and Windows-style paths."""
    text = path.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return path_uri(text.lstrip("/")) or "."


def primary_region(view: FindingView, *, snippets: bool) -> dict[str, Any]:
    """The region of the finding's marked evidence lines, with their masked text when asked.

    Line numbers are the evidence's own file line numbers (``split_lines`` counting); the
    snippet is the joined line text with no gutter, marker column or caret line.
    """
    evidence = next((e for e in view.evidence if e.role == "primary"), None)
    marked = [line for line in evidence.lines if line.marked] if evidence else []
    if not marked:
        return {"startLine": max(view.primary_line, 1)}
    region: dict[str, Any] = {"startLine": marked[0].number, "endLine": marked[-1].number}
    if snippets:
        region["snippet"] = {"text": "\n".join(line.text for line in marked) + "\n"}
    return region


def build_sarif(doc: ReportDocument, settings: SarifSettings | None = None) -> dict[str, Any]:
    """The SARIF 2.1.0 log of ``doc`` within GitHub code scanning's limits.

    Results are ordered by severity rank then report id (the document's own order) and capped
    at ``keep_top`` of at most ``max_results``. When the gzipped log is still above
    :data:`MAX_GZIP_BYTES`, optional payload is shed first (``fullDescription``, then ``help``,
    then snippet text) and only then are results halved. Every cut is recorded in
    ``runs[0].properties.limitations``; the JSON export always holds every finding.
    """
    options = settings or SarifSettings()
    ordered = sorted(doc.views, key=lambda v: (-v.severity_rank, v.report_id))
    cap = min(options.keep_top, options.max_results)
    limitations: list[str] = []
    views = ordered[:cap]
    if len(views) < len(ordered):
        limitations.append(
            f"kept the {len(views)} highest-ranked of {len(ordered)} findings "
            f"(GitHub code scanning limit); the JSON export has all of them"
        )
    ladder = [
        {"full_descriptions": True, "help_text": True, "snippets": options.include_snippets},
        {"full_descriptions": False, "help_text": True, "snippets": options.include_snippets},
        {"full_descriptions": False, "help_text": False, "snippets": options.include_snippets},
        {"full_descriptions": False, "help_text": False, "snippets": False},
    ]
    shed = ("rule full descriptions", "rule help text", "snippet text")
    log: dict[str, Any] = {}
    for step, flags in enumerate(ladder):
        notes = [*limitations, *(f"dropped {name} to fit the upload limit" for name in shed[:step])]
        log = _log(doc, views, limitations=notes, **flags)
        if gzipped_size(log) <= MAX_GZIP_BYTES:
            return log
    while len(views) > 1:
        views = views[: len(views) // 2]
        notes = [
            *(f"dropped {name} to fit the upload limit" for name in shed),
            f"kept the {len(views)} highest-ranked of {len(ordered)} findings to fit the "
            "10 MB gzipped upload limit; the JSON export has all of them",
        ]
        log = _log(
            doc, views, full_descriptions=False, help_text=False, snippets=False, limitations=notes
        )
        if gzipped_size(log) <= MAX_GZIP_BYTES:
            return log
    return log


def dumps(log: dict[str, Any]) -> str:
    """The SARIF text as written: two-space indented, UTF-8, one trailing newline."""
    return json.dumps(log, indent=2, ensure_ascii=False) + "\n"


def gzipped_size(log: dict[str, Any]) -> int:
    """Size in bytes of the gzipped SARIF text, as GitHub measures an upload."""
    return len(gzip.compress(dumps(log).encode("utf-8"), mtime=0))


class SarifRenderer:
    """SARIF 2.1.0 for GitHub code scanning, DefectDojo and IDEs."""

    format = "sarif"
    extension = "sarif"
    binary = False

    def render(
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write ``doc`` to ``out``."""
        settings = context.sarif if isinstance(context, ReportingSettings) else None
        return write_text(out, dumps(build_sarif(doc, settings)))
