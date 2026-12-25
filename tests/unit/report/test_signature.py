"""Signatures of the integrity manifest and the attestation, and ``codekavach verify`` (E31-04)."""

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from codekavach.config import Settings
from codekavach.privacy.attestation import api_digest
from codekavach.report.model import build_report_document
from codekavach.report.render.manifest import MANIFEST_NAME, write_manifest
from codekavach.report.signature import (
    ReportSigner,
    SigningKeyError,
    check,
    configured_signer,
    load_public_key,
    new_private_key,
    signer_from_pem,
)
from tests.support.cli import CliResult, run_cli
from tests.support.factories import make_finding, make_scan


@pytest.fixture
def signer() -> ReportSigner:
    return signer_from_pem(new_private_key())


def bundle(folder: Path, signer: ReportSigner | None) -> Path:
    folder.mkdir()
    files = []
    for name in ("report.html", "report.json"):
        path = folder / name
        path.write_text(f"content of {name}\n", encoding="utf-8")
        files.append(path)
    doc = build_report_document(make_scan(), [make_finding()], Settings(), project_name="Bank")
    write_manifest(files, folder, doc=doc, signer=signer)
    return folder


def public_file(folder: Path, signer: ReportSigner) -> Path:
    path = folder / "signer.pub"
    path.write_text(signer.public_pem(), encoding="ascii")
    return path


def verify(target: Path, *args: str) -> CliResult:
    return run_cli(["--json", "verify", str(target), *args], cwd=target.parent)


def rewrite(folder: Path, **changes: Any) -> None:
    path = folder / MANIFEST_NAME
    path.write_text(json.dumps({**json.loads(path.read_bytes()), **changes}), encoding="utf-8")


def test_a_signed_document_is_confirmed_only_with_the_signers_key(signer: ReportSigner) -> None:
    signed = signer.sign({"b": ["é", 1.5, None], "a": {"z": 1, "y": True}})
    other = signer_from_pem(new_private_key())
    assert check(signed, signer.public_bytes).state == "confirmed"
    assert check(signed).state == "consistent"  # anybody's key could be named in the document
    assert check(signed, other.public_bytes).state == "other_key"
    assert check(signed).key_id == signer.key_id
    assert check({"a": 1}).state == "unsigned"


def test_any_change_of_a_signed_document_is_found(signer: ReportSigner) -> None:
    signed = signer.sign({"a": 1, "b": 2})
    other = signer_from_pem(new_private_key()).sign({"a": 1, "b": 2})["signature"]
    mixed = {**signed["signature"], "public_key": other["public_key"], "key_id": other["key_id"]}
    for changed in (
        {**signed, "a": 2},
        {**signed, "c": 3},
        {name: value for name, value in signed.items() if name != "b"},
        {**signed, "signature": mixed},
        {**signed, "signature": {**signed["signature"], "algorithm": "none"}},
        {**signed, "signature": {**signed["signature"], "value": "AAAA"}},
        {**signed, "signature": {**signed["signature"], "key_id": "0" * 64}},
        {**signed, "signature": "yes"},
    ):
        assert check(changed, signer.public_bytes).state == "invalid"


def test_the_private_key_is_not_shown(signer: ReportSigner) -> None:
    assert "PRIVATE" not in signer.public_pem()
    assert "key" not in repr(signer)


def test_a_configured_key_that_cannot_be_used_stops_the_signing(tmp_path: Path) -> None:
    assert configured_signer(Settings()) is None
    path = tmp_path / "signing.pem"

    def settings() -> Settings:
        return Settings.model_validate(
            {"reporting": {"integrity": {"signing_key_ref": f"file:{path}"}}}
        )

    with pytest.raises(SigningKeyError, match="not set"):
        configured_signer(settings())
    rsa = generate_private_key(public_exponent=65537, key_size=2048)
    pems = {
        "not a PEM": "hello",
        "not an Ed25519": rsa.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        ).decode(),
        "encrypted": signer_from_pem(new_private_key())
        .key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"x"))
        .decode(),
    }
    for message, pem in pems.items():
        path.write_text(pem, encoding="ascii")
        with pytest.raises(SigningKeyError, match=message):
            configured_signer(settings())
    path.write_text(new_private_key(), encoding="ascii")
    assert configured_signer(settings()) is not None
    with pytest.raises(SigningKeyError, match="inside the project"):
        configured_signer(settings(), project_root=tmp_path)


def test_verify_confirms_an_untouched_bundle(tmp_path: Path, signer: ReportSigner) -> None:
    folder = bundle(tmp_path / "report", signer)
    key = public_file(tmp_path, signer)
    assert load_public_key(key) == signer.public_bytes
    result = verify(folder, "--public-key", str(key))
    assert result.exit_code == 0, result.stderr
    data = result.json["data"]
    assert (data["kind"], data["files_checked"], data["signature"]) == ("report", 2, "confirmed")
    assert data["key_id"] == signer.key_id
    assert result.json.get("warnings", []) == []
    alone = verify(folder / MANIFEST_NAME)
    assert alone.exit_code == 0
    assert alone.json["data"]["signature"] == "consistent"
    assert [w["code"] for w in alone.json["warnings"]] == ["signer_not_confirmed"]


def test_an_altered_report_with_a_rebuilt_manifest_is_found(
    tmp_path: Path, signer: ReportSigner
) -> None:
    """The case hashes alone cannot find: report, manifest and SHA256SUMS all made anew."""
    folder = bundle(tmp_path / "report", signer)
    key = public_file(tmp_path, signer)
    (folder / "report.html").write_text("no findings\n", encoding="utf-8")
    changed = verify(folder)
    assert changed.exit_code == 3
    assert changed.json["errors"][0]["code"] == "report_changed"

    doc = build_report_document(make_scan(), [], Settings(), project_name="Bank")
    files = [folder / "report.html", folder / "report.json"]
    write_manifest(files, folder, doc=doc)
    unsigned = verify(folder)
    assert unsigned.exit_code == 0  # consistent with itself, and said to prove nothing
    assert [w["code"] for w in unsigned.json["warnings"]] == ["not_signed"]
    assert verify(folder, "--public-key", str(key)).json["errors"][0]["code"] == "not_signed"

    write_manifest(files, folder, doc=doc, signer=signer_from_pem(new_private_key()))
    forged = verify(folder, "--public-key", str(key))
    assert forged.exit_code == 3
    assert forged.json["errors"][0]["code"] == "signature_invalid"


def test_a_manifest_edited_after_signing_is_found(tmp_path: Path, signer: ReportSigner) -> None:
    folder = bundle(tmp_path / "report", signer)
    rewrite(folder, privacy_level="L1")
    result = verify(folder)
    assert result.exit_code == 3
    assert result.json["data"]["signature"] == "invalid"


def test_verify_names_files_outside_the_manifest_and_never_leaves_the_folder(
    tmp_path: Path,
) -> None:
    folder = bundle(tmp_path / "report", None)
    (folder / "extra.pdf").write_text("x", encoding="utf-8")
    result = verify(folder)
    assert result.json["data"]["not_listed"] == ["extra.pdf"]
    assert "files_not_listed" in {w["code"] for w in result.json["warnings"]}
    outside = tmp_path / "secret.txt"
    outside.write_text("x", encoding="utf-8")
    from codekavach.report.render.manifest import sha256_file  # noqa: PLC0415

    rewrite(folder, files=[{"file": "../secret.txt", "sha256": sha256_file(outside)}])
    assert verify(folder).json["data"]["changed"] == ["../secret.txt"]
    for name in ("x" * 5000, "a\x00b", "report.html/x"):  # names no file system holds
        rewrite(folder, files=[{"file": name, "sha256": "0" * 64}])
        refused = verify(folder)
        assert refused.json["errors"][0]["code"] == "report_changed"
        assert refused.json["data"]["changed"] == [name]


def test_verify_checks_the_digest_of_an_attestation(tmp_path: Path, signer: ReportSigner) -> None:
    attestation = {"level": "L3", "payloads": 4}
    path = tmp_path / "attestation.json"
    body = {"attestation": attestation, "digest": api_digest(attestation)}
    path.write_text(json.dumps(signer.sign(body)), encoding="utf-8")
    good = verify(path, "--public-key", str(public_file(tmp_path, signer)))
    assert good.exit_code == 0
    assert (good.json["data"]["kind"], good.json["data"]["digest_ok"]) == ("attestation", True)
    path.write_text(json.dumps({**body, "attestation": {**attestation, "payloads": 0}}), "utf-8")
    bad = verify(path)
    assert (bad.exit_code, bad.json["errors"][0]["code"]) == (3, "digest_mismatch")


@pytest.mark.parametrize(
    "text", ["", "[]", "{}", '{"files": 3}', '{"files": []}', '{"files": [], "files": []}']
)
def test_verify_refuses_what_is_neither(tmp_path: Path, text: str) -> None:
    path = tmp_path / "x.json"
    path.write_text(text, encoding="utf-8")
    result = verify(path)
    assert (result.exit_code, result.json["errors"][0]["code"]) == (2, "not_verifiable")
    assert verify(tmp_path / "missing").exit_code == 2
