"""The full report as stable, versioned JSON.

Owning epic: E31 (E31-03).

Named ``json.py`` to match the renderer list of docs/ARCHITECTURE.md section 3 (repository
layout). It shadows the standard library only inside its own package, which is safe because
Python 3 imports are absolute: ``import json`` below is the standard library. Keys are sorted,
tuples are arrays and timestamps keep their UTC offset; this export has no size cap, so it
holds every finding even when the SARIF had to drop some.
"""

import json
from pathlib import Path
from typing import Any, Final

from codekavach.report.model.document import ReportDocument
from codekavach.report.render.markdown import write_text
from codekavach.report.render.theme import Theme

JSON_SCHEMA_ID: Final = "codekavach.report/v1"
FORMAT_VERSION: Final = 1


def build_json(doc: ReportDocument) -> dict[str, Any]:
    """The stable, versioned JSON report."""
    att = doc.privacy_attestation
    return {
        "schema": JSON_SCHEMA_ID,
        "format_version": FORMAT_VERSION,
        "report": {
            "id": doc.report_id,
            "version": doc.version,
            "title": doc.title,
            "project": doc.project_name,
            "prepared_by": doc.organisation or None,
            "prepared_for": doc.prepared_for,
            "classification": doc.classification,
            "generated_at": doc.generated_at.isoformat(),
        },
        "scan": {
            "id": str(doc.scan.id),
            "reference": doc.scan_reference,
            "started_at": doc.scan.started_at.isoformat(),
            "finished_at": doc.scan.finished_at.isoformat() if doc.scan.finished_at else None,
            "privacy_level": str(doc.scan.privacy_level.value),
            "provider": doc.scan.provider,
            "model": doc.scan.model,
            "codekavach_version": doc.scan.codekavach_version,
            "config_hash": doc.scan.config_hash,
            "git_commit": doc.scan.git_commit,
            "git_branch": doc.scan.git_branch,
            "git_dirty": doc.scan.git_dirty,
        },
        "summary": doc.facts.model_dump(mode="json") if doc.facts else None,
        "executive_summary": [block.model_dump(mode="json") for block in doc.executive],
        "change": doc.change.model_dump(mode="json") if doc.change.asked else None,
        "suppressed_and_known": {
            **doc.settled.model_dump(mode="json"),
            "summary": list(doc.settled.sentences),
        },
        "roadmap": [item.model_dump(mode="json") for item in doc.roadmap],
        "findings": [view.model_dump(mode="json") for view in doc.views],
        "discoveries": [item.model_dump(mode="json") for item in doc.discoveries],
        "discoveries_dropped": doc.discoveries_dropped,
        "coverage": doc.coverage.model_dump(mode="json"),
        "privacy_attestation": None
        if att is None
        else {
            **att.model_dump(mode="json"),
            "zero_leak": {
                "checked": att.zero_leak.checked,
                "terms_checked": att.zero_leak.terms_checked,
                "occurrences": att.zero_leak.occurrences,
                "passed": att.zero_leak.passed,
            },
        },
        "limitations": [item.model_dump(mode="json") for item in doc.limitations],
        "tools": [tool.model_dump(mode="json") for tool in doc.methodology.tools],
    }


def dumps(document: dict[str, Any]) -> str:
    """Canonical text: sorted keys, two-space indent, UTF-8, one trailing newline."""
    return json.dumps(document, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


class JsonRenderer:
    """The full report as versioned JSON."""

    format = "json"
    extension = "json"
    binary = False

    def render(
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write ``doc`` to ``out``."""
        return write_text(out, dumps(build_json(doc)))
