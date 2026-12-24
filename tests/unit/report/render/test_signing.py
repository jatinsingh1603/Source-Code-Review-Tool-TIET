"""PDF signing: made with the client's certificate, without a network, or refused (E31-04)."""

import base64
import datetime as dt
import io
import socket
import sys
from pathlib import Path

import pydyf  # type: ignore[import-untyped]
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    pkcs12,
)
from cryptography.x509.oid import NameOID
from pyhanko.keys import load_certs_from_pemder_data
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.status import PdfSignatureStatus, SignatureCoverageLevel
from pyhanko_certvalidator import ValidationContext

from codekavach.config.models.reporting import IntegritySettings, ReportingSettings
from codekavach.config.models.root import Settings
from codekavach.report.model.build import build_report_document
from codekavach.report.render.base import RenderError
from codekavach.report.render.pdf import PdfRenderer
from codekavach.report.render.signing import SIGNING_EXTRA, check_signing, signed
from tests.support.factories import make_finding, make_scan

PHRASE = "a passphrase of the test"
KEY = ec.generate_private_key(ec.SECP256R1())


def _certificate() -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test signer")])
    now = dt.datetime.now(dt.UTC)
    usage = x509.KeyUsage(
        digital_signature=True, content_commitment=True, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
        encipher_only=False, decipher_only=False,
    )  # fmt: skip
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(KEY.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(usage, critical=True)
        .sign(KEY, hashes.SHA256())
    )


CERTIFICATE = _certificate()


def bundle(phrase: str | None = None) -> bytes:
    lock = BestAvailableEncryption(phrase.encode()) if phrase else NoEncryption()
    return pkcs12.serialize_key_and_certificates(b"signer", KEY, CERTIFICATE, None, lock)


def integrity(**values: object) -> IntegritySettings:
    return ReportingSettings.model_validate({"integrity": values}).integrity


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("signing a report opened a connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def _pdf() -> bytes:
    document = pydyf.PDF()
    page = pydyf.Stream([b"q Q"])
    document.add_object(page)
    box = pydyf.Array([0, 0, 200, 200])
    parent = document.pages.reference
    document.add_page(
        pydyf.Dictionary(
            {"Type": "/Page", "Parent": parent, "Contents": page.reference, "MediaBox": box}
        )
    )
    out = io.BytesIO()
    document.write(out)
    return out.getvalue()


def _status(data: bytes) -> PdfSignatureStatus:
    """What a verifier says that trusts the test certificate and may not go online."""
    (signature,) = PdfFileReader(io.BytesIO(data)).embedded_signatures
    assert signature.sig_object["/SubFilter"] == "/ETSI.CAdES.detached"
    assert not signature.signer_info["unsigned_attrs"], "a time stamp of a third party"
    trusted = list(load_certs_from_pemder_data(CERTIFICATE.public_bytes(Encoding.DER)))
    return validate_pdf_signature(
        signature, ValidationContext(trust_roots=trusted, allow_fetching=False)
    )


def test_no_signature_asked_for_changes_nothing() -> None:
    check_signing(integrity())
    check_signing(None)
    assert signed(b"%PDF", integrity()) == b"%PDF"


@pytest.mark.usefixtures("no_network")
@pytest.mark.parametrize("phrase", [None, PHRASE])
@pytest.mark.parametrize("scheme", ["file", "env"])
def test_a_signed_pdf_verifies_against_the_certificate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scheme: str, phrase: str | None
) -> None:
    values: dict[str, object] = {"sign_pdf": True}
    if scheme == "file":
        path = tmp_path / "signer.p12"
        path.write_bytes(bundle(phrase))
        path.chmod(0o600)
        values["certificate_ref"] = f"file:{path}"
    else:
        monkeypatch.setenv("CK_SIGNING_P12", base64.b64encode(bundle(phrase)).decode())
        values["certificate_ref"] = "env:CK_SIGNING_P12"
    if phrase:
        monkeypatch.setenv("CK_SIGNING_PHRASE", phrase)
        values["certificate_passphrase_ref"] = "env:CK_SIGNING_PHRASE"
    data = signed(_pdf(), integrity(**values))
    status = _status(data)
    assert status.bottom_line
    changed = bytearray(data)
    changed[data.index(b"q Q")] = ord("Q")
    assert not _status(bytes(changed)).intact


def test_a_signature_without_a_certificate_is_refused() -> None:
    with pytest.raises(RenderError, match="certificate_ref") as caught:
        check_signing(integrity(sign_pdf=True))
    assert caught.value.reason_code == "missing_certificate"


def test_a_signature_without_the_engine_names_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "pyhanko.sign.signers", None)
    with pytest.raises(RenderError, match=SIGNING_EXTRA) as caught:
        check_signing(integrity(sign_pdf=True, certificate_ref="env:CK_SIGNING_P12"))
    assert caught.value.reason_code == "missing_optional_extra"


@pytest.mark.parametrize("case", ["unset", "not base64", "no bundle", "wrong phrase", "in project"])
def test_a_certificate_that_cannot_be_used_is_refused_without_its_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    values: dict[str, object] = {"sign_pdf": True, "certificate_ref": "env:CK_SIGNING_P12"}
    if case == "not base64":
        monkeypatch.setenv("CK_SIGNING_P12", "canary-value!")
    elif case == "no bundle":
        monkeypatch.setenv("CK_SIGNING_P12", base64.b64encode(b"canary-value").decode())
    elif case == "wrong phrase":
        monkeypatch.setenv("CK_SIGNING_P12", base64.b64encode(bundle(PHRASE)).decode())
        monkeypatch.setenv("CK_SIGNING_PHRASE", "canary-value")
        values["certificate_passphrase_ref"] = "env:CK_SIGNING_PHRASE"
    elif case == "in project":
        (tmp_path / "signer.p12").write_bytes(bundle())
        values["certificate_ref"] = f"file:{tmp_path / 'signer.p12'}"
    with pytest.raises(RenderError) as caught:
        check_signing(integrity(**values), project_root=tmp_path)
    assert caught.value.reason_code == "invalid_certificate"
    assert "canary-value" not in str(caught.value)


def test_the_pdf_renderer_refuses_before_writing(tmp_path: Path) -> None:
    context = ReportingSettings.model_validate({"integrity": {"sign_pdf": True}})
    out = tmp_path / "report.pdf"
    with pytest.raises(RenderError) as caught:
        PdfRenderer().render(object(), out, context=context)  # type: ignore[arg-type]
    assert caught.value.reason_code == "missing_certificate"
    assert not out.exists()


@pytest.mark.usefixtures("no_network")
def test_the_report_itself_is_signed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    renderer = PdfRenderer()
    if renderer.check_prerequisites():
        pytest.skip("WeasyPrint or Pango is not installed")
    monkeypatch.setenv("CK_SIGNING_P12", base64.b64encode(bundle()).decode())
    context = ReportingSettings.model_validate(
        {"integrity": {"sign_pdf": True, "certificate_ref": "env:CK_SIGNING_P12"}}
    )
    document = build_report_document(make_scan(), [make_finding()], Settings())
    out = renderer.render(document, tmp_path / "report.pdf", context=context)
    status = _status(out.read_bytes())
    assert status.bottom_line and status.coverage is SignatureCoverageLevel.ENTIRE_FILE
