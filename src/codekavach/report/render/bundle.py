"""The compliance annex, the report bundle and the integrity manifest.

Owning epic: E31 (E31-04).

* ``ComplianceRenderer`` writes the control-versus-finding matrix as its own HTML document. It
  presents findings as evidence against a clause, never as an opinion of compliance.
* The delta report between two scans lives in ``report.model.delta`` and ``report.render.delta``.
* ``render_bundle`` renders several formats at once and records them, and every format that
  failed, in the integrity manifest of ``report.render.manifest``.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from jinja2 import FunctionLoader, StrictUndefined, select_autoescape
from jinja2.sandbox import SandboxedEnvironment
from markupsafe import Markup

from codekavach.report.model.document import ReportDocument
from codekavach.report.render.html import (
    REPORT_CSP,
    _css_source,
    _template_source,
    compliance_rows,
    running_header,
)
from codekavach.report.render.manifest import (
    MANIFEST_NAME,
    SUMS_NAME,
    sha256_file,
    verify_manifest,
    write_manifest,
)
from codekavach.report.render.theme import DEFAULT_THEME, Theme


def _env() -> SandboxedEnvironment:
    return SandboxedEnvironment(
        loader=FunctionLoader(_template_source),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _css(theme: Theme) -> Markup:
    return Markup(  # noqa: S704 - generated from validated theme values
        _css_source("html/report.css", theme) + _css_source("html/screen.css", theme)
    )


class ComplianceRenderer:
    """Writes the compliance annex as a standalone HTML document."""

    format = "compliance"
    extension = "compliance.html"
    binary = False

    def render(
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write the annex of ``doc`` to ``out``."""
        rows = compliance_rows(doc)
        frameworks = sorted({row.framework for row in rows})
        views = {view.report_id: view for view in doc.views}
        tops = {
            row.clause + row.framework: max(
                (views[rid] for rid in row.ids), key=lambda v: v.severity_rank
            ).severity
            for row in rows
        }
        page = (
            _env()
            .get_template("html/annex.html.j2")
            .render(
                doc=doc,
                rows=rows,
                frameworks=frameworks,
                tops=tops,
                csp=REPORT_CSP,
                css=_css(theme or DEFAULT_THEME),
                header=running_header(doc.classification),
            )
        )
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(page, encoding="utf-8", newline="\n")
        return out


DEFAULT_BUNDLE: Final = (
    "html",
    "pdf",
    "sarif",
    "json",
    "csv",
    "xlsx",
    "docx",
    "markdown",
    "compliance",
)


def render_bundle(
    doc: ReportDocument,
    out_dir: Path,
    *,
    formats: Sequence[str] = DEFAULT_BUNDLE,
    stem: str = "report",
    theme: Theme | None = None,
    manifest: bool = True,
) -> tuple[dict[str, Path], dict[str, str]]:
    """Render ``formats`` of ``doc`` into ``out_dir`` and write the integrity manifest.

    Returns the written files by format and, for each format that could not be written, its
    reason code (never the error text, which may quote report content). This is the entry point
    for the API server and other callers that want every format at once.
    """
    from codekavach.report.render.base import renderer_registry  # noqa: PLC0415 - avoid cycle

    registry = renderer_registry()
    written: dict[str, Path] = {}
    failed: dict[str, str] = {}
    for name in formats:
        if name not in registry.names():
            failed[name] = "renderer_unavailable"
            continue
        renderer = registry.get(name)
        target = out_dir / f"{stem}.{renderer.extension}"
        try:
            try:
                path = renderer.render(doc, target, theme=theme)  # type: ignore[call-arg]
            except TypeError:
                path = renderer.render(doc, target)
            written[name] = Path(path)
        except Exception as error:  # noqa: BLE001 - one format must not stop the others
            reason = getattr(error, "reason_code", None)
            failed[name] = reason if isinstance(reason, str) else "render_failed"
    if manifest and written:
        manifest_path, sums = write_manifest(
            list(written.values()),
            out_dir,
            doc=doc,
            formats={path.name: name for name, path in written.items()},
            failed=failed,
        )
        written["manifest"] = manifest_path
        written["sha256sums"] = sums
    return written, failed


__all__ = [
    "DEFAULT_BUNDLE",
    "MANIFEST_NAME",
    "SUMS_NAME",
    "ComplianceRenderer",
    "render_bundle",
    "sha256_file",
    "verify_manifest",
    "write_manifest",
]
