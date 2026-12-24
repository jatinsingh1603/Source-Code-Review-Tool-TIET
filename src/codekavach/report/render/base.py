"""The renderer protocol, the render context and the record of a written file.

Owning epic: E13. MVP; extended by E31 (E31-01), which adds DOCX, SARIF, JSON, CSV, XLSX and
Markdown, the ``FullRenderer`` protocol with declared prerequisites, ``RenderContext`` and
``RenderedFile``.

A renderer receives a finished ``ReportDocument`` and never a ``CodeSlice``, a ``SanitisedPayload``
or a vault value, so no renderer can send or write anything that the document does not already
hold. Renderers are registered in the ``codekavach.renderers`` entry-point group; a further format
arrives as a registration, not as an edit to the report stage. The registry itself lives in
``codekavach.report.render.registry``; ``RendererRegistry`` and ``renderer_registry`` stay
importable from here.

A plugin renderer needs only ``format``, ``extension`` and ``render(doc, out)``. Everything else a
``FullRenderer`` declares is optional and read through ``renderer_requires`` and
``check_prerequisites``, which fall back to defaults.
"""

import hashlib
import importlib.util
import inspect
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar, Final, Protocol, runtime_checkable

from codekavach.config.models.reporting import ReportingSettings
from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.report.model.document import ReportDocument, ReportOutput
from codekavach.report.render.registry import RendererRegistry, renderer_registry

__all__ = [
    "REASON_CODES",
    "FullRenderer",
    "RenderContext",
    "RenderError",
    "RenderedFile",
    "Renderer",
    "RendererRegistry",
    "check_prerequisites",
    "render_document",
    "rendered_file",
    "renderer_registry",
    "renderer_requires",
]

_log = get_logger(__name__)

REASON_CODES: Final = frozenset(
    {
        "missing_system_library",
        "missing_optional_extra",
        "template_error",
        "asset_not_found",
        "output_too_large",
        "unsupported_language",
        "missing_baseline",
        "missing_certificate",
        "invalid_certificate",
        "signing_failed",
        "endpoint_not_allowed",
    }
)
PREREQUISITE_CHECK_FAILED: Final = "prerequisite check failed"


class RenderError(Exception):
    """A renderer could not write its format; ``reason_code`` is one of ``REASON_CODES``."""

    def __init__(self, message: str, *, reason_code: str = "template_error") -> None:
        super().__init__(message)
        self.reason_code = reason_code if reason_code in REASON_CODES else "template_error"


@runtime_checkable
class Renderer(Protocol):
    """One output format: the minimum every renderer, built-in or plugin, provides.

    Built-in renderers also set ``binary: bool`` and accept keyword-only ``theme`` and
    ``context`` arguments with defaults, so the call ``renderer.render(doc, out)`` always works.
    """

    format: str
    extension: str

    def render(self, doc: ReportDocument, out: Path) -> Path:
        """Write ``doc`` to the file ``out`` and return the path written."""


@runtime_checkable
class FullRenderer(Renderer, Protocol):
    """A renderer that also declares what it needs; every member beyond ``Renderer`` is optional.

    ``requires`` names importable modules (``"weasyprint"``, ``"docx"``) the format needs, and
    ``check_prerequisites()`` returns what is missing without raising, empty when the format can be
    written. A renderer without them is treated as needing nothing (see ``renderer_requires`` and
    ``check_prerequisites``).
    """

    binary: bool
    requires: tuple[str, ...]

    def check_prerequisites(self) -> tuple[str, ...]:
        """What is missing for this format, empty when it can render; never raises."""


class RenderContext(KavachModel):
    """What a renderer may use besides the document: assets, helpers and a fixed clock.

    ``source_date_epoch`` (the reproducible-builds convention) wins over ``now``, so two renders
    of one document with the same epoch are byte-identical.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    assets_dir: Path | None = None
    snippet_renderer: Any = None
    chart_renderer: Any = None
    now: datetime | None = None
    source_date_epoch: int | None = None

    @property
    def timestamp(self) -> datetime | None:
        """The moment to print in the report: the epoch when set, else ``now``, else None."""
        if self.source_date_epoch is not None:
            return datetime.fromtimestamp(self.source_date_epoch, tz=UTC)
        return self.now


RenderedFile = ReportOutput
"""One written report file (format, path, size, SHA-256): the ``report.outputs`` record."""


def rendered_file(format: str, path: Path | str) -> RenderedFile:  # noqa: A002 - the field name
    """The record of the file at ``path`` written for ``format``, with its size and SHA-256."""
    data = Path(path).read_bytes()
    return RenderedFile(
        format=format,
        path=str(path),
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def render_document(
    renderer: Any,
    document: ReportDocument,
    target: Path,
    settings: Any,
    *,
    project_root: Path | None = None,
) -> Path:
    """Call ``renderer``, handing it the ``reporting`` settings when it takes a ``context``.

    The built-in renderers read their ``reporting.<format>`` subsection and the selected compliance
    frameworks from it, so every caller that has settings renders through this function; a plugin
    renderer written to the two-argument protocol keeps working unchanged. A renderer that takes a
    ``theme`` gets the one ``reporting.theme`` and ``reporting.chart_style`` choose; a theme file is
    looked for in ``project_root`` and ``reporting.template_dir``. A renderer that takes a
    ``project_root`` gets it too.
    """
    try:
        parameters = inspect.signature(renderer.render).parameters
    except (TypeError, ValueError):
        parameters = {}  # type: ignore[assignment]
    from codekavach.report.render.theme import load_theme  # noqa: PLC0415 - it imports this module

    options: dict[str, Any] = {}
    if "context" in parameters:
        options["context"] = settings
    if "theme" in parameters and isinstance(settings, ReportingSettings):
        options["theme"], _ = load_theme(settings, project_root=project_root)
    if "project_root" in parameters:
        options["project_root"] = project_root
    return Path(renderer.render(document, target, **options) or target)


def renderer_requires(renderer: object) -> tuple[str, ...]:
    """The modules ``renderer`` declares it needs; empty when it declares none."""
    declared = getattr(renderer, "requires", ())
    if isinstance(declared, str):
        return (declared,)
    try:
        return tuple(str(name) for name in declared)
    except TypeError:
        return ()


def _module_missing(name: str) -> bool:
    top = name.split(".", 1)[0]
    try:
        return importlib.util.find_spec(top) is None
    except (ImportError, ValueError):
        return True


def check_prerequisites(renderer: object) -> tuple[str, ...]:
    """What ``renderer`` is missing, empty when it can render; never raises.

    A renderer's own ``check_prerequisites()`` is used when it has one; otherwise each module named
    in ``requires`` is looked up without being imported.
    """
    check = getattr(renderer, "check_prerequisites", None)
    if callable(check):
        try:
            result = check()
        except Exception as error:  # noqa: BLE001 - a broken check is a missing prerequisite
            _log.debug("prerequisite_check_failed", error_type=type(error).__name__)
            return (PREREQUISITE_CHECK_FAILED,)
        if not result:
            return ()
        if isinstance(result, str):
            return (result,)
        return tuple(str(item) for item in result)
    return tuple(name for name in renderer_requires(renderer) if _module_missing(name))
