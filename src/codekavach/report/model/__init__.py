"""Report model: ReportDocument and section models.

Owning epic: E30. Normative layout: docs/ARCHITECTURE.md section 3.

``build_report_document`` is loaded when it is first asked for: the document holds narrative blocks
and the narrative reads finding views of this package, so loading the builder here would make the
result depend on which of the two packages is imported first.
"""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from codekavach.report.model.build import build_report_document

__all__ = ["build_report_document"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from codekavach.report.model.build import build_report_document  # noqa: PLC0415

        return build_report_document
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
