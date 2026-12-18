"""The PDF signature check: refuse a signature the run cannot make (E31-04).

Owning epic: E31 (E31-04).

``reporting.integrity.sign_pdf`` asks for a PAdES signature through the optional
``report-signing`` extra (pyHanko). Until that extra and its network exception are approved, the
check refuses before any PDF is written, so a report asked to be signed is never delivered
unsigned: without ``certificate_ref`` it fails with ``missing_certificate``, and without the
signing engine with ``missing_optional_extra``.
"""

import importlib
from typing import Final

from codekavach.report.render.base import RenderError

SIGNING_EXTRA: Final = "report-signing"


def check_signing(integrity: object) -> None:
    """Raise when ``integrity`` asks for a PDF signature this run cannot make.

    Raises:
        RenderError: ``missing_certificate`` when no certificate is referenced,
            ``missing_optional_extra`` when the signing engine is not available.
    """
    if getattr(integrity, "sign_pdf", False) is not True:
        return
    if getattr(integrity, "certificate_ref", None) is None:
        raise RenderError(
            "reporting.integrity.sign_pdf needs reporting.integrity.certificate_ref",
            reason_code="missing_certificate",
        )
    try:
        importlib.import_module("pyhanko")
    except ImportError as error:
        raise RenderError(
            f"a signed PDF needs the {SIGNING_EXTRA} extra (pyHanko)",
            reason_code="missing_optional_extra",
        ) from error
    raise RenderError(
        f"PDF signing through the {SIGNING_EXTRA} extra is not available in this version",
        reason_code="missing_optional_extra",
    )
