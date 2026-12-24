"""The signature on the PDF report, a PAdES signature inside the file (E31-04).

Owning epic: E31 (E31-04).

``reporting.integrity.sign_pdf`` signs the finished PDF with the private key and certificate of
``reporting.integrity.certificate_ref`` through the optional ``report-signing`` extra (pyHanko).
A report that was asked to be signed is never delivered unsigned: everything that can be checked
beforehand is checked before a PDF is made, and the file is written only once it is signed.

Nothing here opens a connection. The time in the signature is the clock of this machine, and no
time-stamping authority, revocation list or issuer certificate is fetched: naming one would tell a
third party when a report on which client was signed (I1, ADR-0048).
"""

import importlib
import io
import warnings
from pathlib import Path
from typing import Any, Final

from codekavach.config.errors import ConfigError
from codekavach.config.keys import resolve_secret, resolve_secret_bytes
from codekavach.report.render.base import RenderError

SIGNING_EXTRA: Final = "report-signing"
SIGNATURE_FIELD: Final = "CodeKavachSignature"


def _wanted(integrity: object) -> bool:
    return getattr(integrity, "sign_pdf", False) is True


def _load(integrity: object, project_root: Path | None) -> Any:
    """The signer made of the configured certificate.

    Raises:
        RenderError: as ``check_signing``. The message never says more about the key than that it
            cannot be used.
    """
    reference = getattr(integrity, "certificate_ref", None)
    if reference is None:
        raise RenderError(
            "reporting.integrity.sign_pdf needs reporting.integrity.certificate_ref",
            reason_code="missing_certificate",
        )
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # pyHanko loads algorithms we do not use
            signers = importlib.import_module("pyhanko.sign.signers")
    except ImportError as error:
        raise RenderError(
            f"a signed PDF needs the {SIGNING_EXTRA} extra (pyHanko)",
            reason_code="missing_optional_extra",
        ) from error
    phrase_ref = getattr(integrity, "certificate_passphrase_ref", None)
    try:
        bundle = resolve_secret_bytes(reference, project_root=project_root)
        phrase = (
            None
            if phrase_ref is None
            else resolve_secret(phrase_ref, project_root=project_root).get_secret_value().encode()
        )
    except ConfigError as error:
        raise RenderError(
            f"the signing certificate cannot be read: {error.issues[0].message}",
            reason_code="invalid_certificate",
        ) from None
    try:
        signer = signers.SimpleSigner.load_pkcs12_data(bundle, other_certs=[], passphrase=phrase)
    except Exception:  # noqa: BLE001 - the text of the library may describe the key
        signer = None
    if signer is None or signer.signing_cert is None:
        raise RenderError(
            "reporting.integrity.certificate_ref holds no PKCS#12 file with a private key and its "
            "certificate, or reporting.integrity.certificate_passphrase_ref does not open it",
            reason_code="invalid_certificate",
        )
    return signer


def check_signing(integrity: object, *, project_root: Path | None = None) -> None:
    """Raise when ``integrity`` asks for a PDF signature this run cannot make.

    Raises:
        RenderError: ``missing_certificate`` when no certificate is referenced,
            ``invalid_certificate`` when it cannot be used, ``missing_optional_extra`` when the
            signing engine is not installed.
    """
    if _wanted(integrity):
        _load(integrity, project_root)


def signed(pdf: bytes, integrity: object, *, project_root: Path | None = None) -> bytes:
    """``pdf`` with the signature ``integrity`` asks for; unchanged when it asks for none.

    Raises:
        RenderError: as ``check_signing``, and ``signing_failed`` when the signature is not made.
    """
    if not _wanted(integrity):
        return pdf
    signer = _load(integrity, project_root)
    signers = importlib.import_module("pyhanko.sign.signers")
    fields = importlib.import_module("pyhanko.sign.fields")
    writer = importlib.import_module("pyhanko.pdf_utils.incremental_writer")
    try:
        out = signers.sign_pdf(
            writer.IncrementalPdfFileWriter(io.BytesIO(pdf)),
            signers.PdfSignatureMetadata(
                field_name=SIGNATURE_FIELD,
                md_algorithm="sha256",
                subfilter=fields.SigSeedSubFilter.PADES,
            ),
            signer=signer,
            timestamper=None,
        )
    except Exception as error:  # noqa: BLE001 - as above
        raise RenderError(
            f"the PDF could not be signed ({type(error).__name__})", reason_code="signing_failed"
        ) from None
    data: bytes = out.getvalue()
    return data
