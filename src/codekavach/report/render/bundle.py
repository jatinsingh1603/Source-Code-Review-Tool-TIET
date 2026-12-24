"""The compliance annex, the report bundle and the integrity manifest.

Owning epic: E31 (E31-04).

* ``ComplianceRenderer`` keeps the annex reachable under its earlier name ``compliance``; the
  annex itself is ``report.render.annex``, which presents findings as evidence against a clause,
  never as an opinion of compliance.
* The delta report between two scans lives in ``report.model.delta`` and ``report.render.delta``.
* ``render_bundle`` renders several formats at once and records them, and every format that
  failed, in the integrity manifest of ``report.render.manifest``.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Final

from codekavach.report.model.document import ReportDocument
from codekavach.report.render.annex import ComplianceAnnexRenderer
from codekavach.report.render.manifest import (
    MANIFEST_NAME,
    SUMS_NAME,
    sha256_file,
    verify_manifest,
    write_manifest,
)
from codekavach.report.render.theme import Theme
from codekavach.report.signature import ReportSigner


class ComplianceRenderer(ComplianceAnnexRenderer):
    """The annex under its earlier registry name ``compliance``, as ``report.compliance.html``.

    It renders the same ``ComplianceAnnex`` model as ``annex``, so the two cannot disagree.
    """

    format = "compliance"
    extension = "compliance.html"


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
    signer: ReportSigner | None = None,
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
            signer=signer,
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
