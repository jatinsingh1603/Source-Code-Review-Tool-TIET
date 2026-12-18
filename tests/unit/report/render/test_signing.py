"""PDF signing: refused before any PDF is written when it cannot be made (E31-04)."""

import sys
import types
from pathlib import Path

import pytest

from codekavach.config.models.reporting import ReportingSettings
from codekavach.report.render.base import RenderError
from codekavach.report.render.pdf import PdfRenderer
from codekavach.report.render.signing import SIGNING_EXTRA, check_signing


def integrity(**values: object) -> object:
    return ReportingSettings.model_validate({"integrity": values}).integrity


def test_no_signature_asked_for_passes() -> None:
    check_signing(integrity())
    check_signing(None)


def test_a_signature_without_a_certificate_is_refused() -> None:
    with pytest.raises(RenderError, match="certificate_ref") as caught:
        check_signing(integrity(sign_pdf=True))
    assert caught.value.reason_code == "missing_certificate"


def test_a_signature_without_the_engine_names_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "pyhanko", None)
    with pytest.raises(RenderError, match=SIGNING_EXTRA) as caught:
        check_signing(integrity(sign_pdf=True, certificate_ref="env:CK_SIGNING_P12"))
    assert caught.value.reason_code == "missing_optional_extra"


def test_an_installed_engine_still_does_not_produce_an_unsigned_pdf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "pyhanko", types.ModuleType("pyhanko"))
    with pytest.raises(RenderError) as caught:
        check_signing(integrity(sign_pdf=True, certificate_ref="env:CK_SIGNING_P12"))
    assert caught.value.reason_code == "missing_optional_extra"


def test_the_pdf_renderer_refuses_before_writing(tmp_path: Path) -> None:
    context = ReportingSettings.model_validate({"integrity": {"sign_pdf": True}})
    out = tmp_path / "report.pdf"
    with pytest.raises(RenderError) as caught:
        PdfRenderer().render(object(), out, context=context)  # type: ignore[arg-type]
    assert caught.value.reason_code == "missing_certificate"
    assert not out.exists()
