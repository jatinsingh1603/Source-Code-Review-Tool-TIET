"""The integrity manifest: which files belong to which scan, and that none was altered.

Owning epic: E31 (E31-04).

``write_manifest`` records every rendered file's SHA-256 and size with the identifiers a reader
needs to tie them to one scan (scan id, repository commit, generator, rule pack and engine
versions, privacy level, model, prompt template hashes, ledger head) as ``report.manifest.json``,
and the same hashes as a ``sha256sum -c`` compatible ``SHA256SUMS``. A format that failed is
listed with its reason code, so a reader knows it is missing on purpose and not lost. With a signer
the manifest carries an Ed25519 signature (``report.signature``), which covers every listed file.

``generated_at`` honours ``SOURCE_DATE_EPOCH``, so two runs over the same document give the same
bytes. The pipeline's own ``scan.manifest`` artefact (E04-24) is a different file and is never
touched here. ``document_content_hash`` hashes the document's canonical JSON without its
generation time; once the document computes its own content hash (E30-01) the manifest records
that value instead.
"""

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar, Final

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.timeutil import utc_now
from codekavach.report.model.document import ReportDocument
from codekavach.report.signature import ReportSigner

MANIFEST_NAME: Final = "report.manifest.json"
LEGACY_MANIFEST_NAME: Final = "manifest.json"
"""The v1 manifest's file name; ``verify_manifest`` still reads it in bundles written before."""
SUMS_NAME: Final = "SHA256SUMS"
MANIFEST_SCHEMA: Final = "codekavach.report-manifest/v2"
MANIFEST_MODE: Final = 0o640
EPOCH_VARIABLE: Final = "SOURCE_DATE_EPOCH"
GENERATOR: Final = "codekavach"
_CHUNK: Final = 65536


class ArtefactHash(KavachModel):
    """One rendered file: its name in the output folder, size and SHA-256."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    file: str
    format: str | None = None
    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class FailedFormat(KavachModel):
    """A format that was requested and not written, with its reason code (never error text)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    format: str
    reason_code: str


class IntegrityManifest(KavachModel):
    """What ``report.manifest.json`` holds."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    report_id: str
    scan_id: str
    scan_reference: str | None = None
    project: str
    classification: str
    repository_commit: str | None = None
    repository_dirty: bool | None = None
    generated_at: datetime
    generator: str = GENERATOR
    generator_version: str
    config_hash: str
    privacy_level: str
    model_identifier: str | None = None
    rule_pack_versions: tuple[str, ...] = ()
    engine_versions: tuple[tuple[str, str], ...] = ()
    prompt_template_hashes: tuple[tuple[str, str], ...] = ()
    ledger_head_hash: str | None = None
    document_content_hash: str
    files: tuple[ArtefactHash, ...] = ()
    failed: tuple[FailedFormat, ...] = ()

    def to_json(self, signer: ReportSigner | None = None) -> str:
        """The manifest as JSON with its schema tag first, keys in a stable order, and signed."""
        data: dict[str, Any] = {"schema": MANIFEST_SCHEMA}
        data.update(self.model_dump(mode="json"))
        if signer is not None:
            data = signer.sign(data)
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def sha256_file(path: Path) -> str:
    """The SHA-256 of ``path``, read in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generation_time(environ: Mapping[str, str] | None = None) -> datetime:
    """``SOURCE_DATE_EPOCH`` as a UTC time when it is a whole number of seconds, else now."""
    value = (os.environ if environ is None else environ).get(EPOCH_VARIABLE, "").strip()
    if value.isdigit():
        return datetime.fromtimestamp(int(value), tz=UTC)
    return utc_now()


def document_content_hash(doc: ReportDocument) -> str:
    """SHA-256 of ``doc``'s canonical JSON, leaving out when it was generated."""
    data = doc.model_dump(mode="json", exclude={"generated_at"})
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _prompt_hashes(doc: ReportDocument) -> tuple[tuple[str, str], ...]:
    """``(task/version, sha256)`` of each prompt whose answer a finding of this report rests on.

    The hash is the one recorded with the answer: it covers the task template, the shared primer
    and, when used, the example bank (``TemplatedTask.prompt_hash``). A review stored before the
    hash was recorded falls back to the published template of its task and version.
    """
    from codekavach.llm.prompts.loader import PUBLISHED  # noqa: PLC0415 - a constant table

    used = {
        (f"{review.task}/{review.prompt_version}", digest)
        for finding in doc.findings
        for review in finding.provenance.llm_reviews
        if review.prompt_version
        and (digest := review.prompt_hash or PUBLISHED.get((review.task, review.prompt_version)))
    }
    return tuple(sorted(used))


def _model_identifier(doc: ReportDocument) -> str | None:
    scan = doc.scan
    if scan.provider and scan.model:
        return f"{scan.provider}/{scan.model}"
    return scan.model or scan.provider


def build_manifest(
    files: Sequence[Path],
    doc: ReportDocument,
    *,
    formats: Mapping[str, str] | None = None,
    failed: Mapping[str, str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> IntegrityManifest:
    """The manifest for ``files`` (missing files are left out) rendered from ``doc``.

    ``formats`` maps a file name to the format that wrote it; ``failed`` maps a format that was
    not written to its reason code.
    """
    names = formats or {}
    entries = tuple(
        ArtefactHash(
            file=path.name,
            format=names.get(path.name),
            size_bytes=path.stat().st_size,
            sha256=sha256_file(path),
        )
        for path in sorted({p for p in files if p.is_file()}, key=lambda p: p.name)
    )
    attestation = doc.privacy_attestation
    return IntegrityManifest(
        report_id=doc.report_id,
        scan_id=str(doc.scan.id),
        scan_reference=doc.scan_reference,
        project=doc.project_name,
        classification=doc.classification,
        repository_commit=doc.scan.git_commit,
        repository_dirty=doc.scan.git_dirty,
        generated_at=generation_time(environ),
        generator_version=doc.scan.codekavach_version,
        config_hash=doc.scan.config_hash,
        privacy_level=str(doc.scan.privacy_level.value),
        model_identifier=_model_identifier(doc),
        rule_pack_versions=tuple(doc.methodology.rule_packs),
        engine_versions=tuple((tool.name, tool.version) for tool in doc.methodology.tools),
        prompt_template_hashes=_prompt_hashes(doc),
        ledger_head_hash=attestation.ledger_head_hash if attestation else None,
        document_content_hash=document_content_hash(doc),
        files=entries,
        failed=tuple(
            FailedFormat(format=name, reason_code=code)
            for name, code in sorted((failed or {}).items())
        ),
    )


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")
    if os.name != "nt":
        path.chmod(MANIFEST_MODE)


def write_manifest(
    files: Sequence[Path],
    out_dir: Path,
    *,
    doc: ReportDocument,
    formats: Mapping[str, str] | None = None,
    failed: Mapping[str, str] | None = None,
    environ: Mapping[str, str] | None = None,
    signer: ReportSigner | None = None,
) -> tuple[Path, Path]:
    """Write ``report.manifest.json`` and ``SHA256SUMS`` into ``out_dir``; return both paths.

    ``SHA256SUMS`` lists every file and, last, the manifest itself.
    """
    manifest = build_manifest(files, doc, formats=formats, failed=failed, environ=environ)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / MANIFEST_NAME
    _write(manifest_path, manifest.to_json(signer))
    lines = [f"{item.sha256}  {item.file}" for item in manifest.files]
    lines.append(f"{sha256_file(manifest_path)}  {MANIFEST_NAME}")
    sums = out_dir / SUMS_NAME
    _write(sums, "\n".join(lines) + "\n")
    return manifest_path, sums


def verify_manifest(out_dir: Path) -> list[str]:
    """The files whose hash no longer matches the manifest; empty when all match.

    A bundle written before v2 has ``manifest.json`` instead, with the same ``files`` list.
    """
    return changed_files(out_dir, json.loads(find_manifest(out_dir).read_text(encoding="utf-8")))


def find_manifest(out_dir: Path) -> Path:
    """The manifest of the bundle in ``out_dir``, under its name or the one before v2."""
    path = out_dir / MANIFEST_NAME
    legacy = out_dir / LEGACY_MANIFEST_NAME
    return legacy if not path.is_file() and legacy.is_file() else path


def changed_files(out_dir: Path, manifest: Mapping[str, Any]) -> list[str]:
    """The files listed in ``manifest`` that ``out_dir`` lacks or holds with another hash.

    A name that is not a plain file name counts as changed: the manifest may come from anybody.
    """
    bad = []
    for item in manifest["files"]:
        name = str(item["file"])
        path = out_dir / name
        plain = name not in {"", ".", ".."} and not set(name) & {"/", "\\", "\x00"}
        try:
            same = plain and path.is_file() and sha256_file(path) == item["sha256"]
        except (OSError, ValueError):  # no file system has such a name, or it cannot be read
            same = False
        if not same:
            bad.append(name)
    return bad


__all__ = [
    "LEGACY_MANIFEST_NAME",
    "MANIFEST_NAME",
    "MANIFEST_SCHEMA",
    "SUMS_NAME",
    "ArtefactHash",
    "FailedFormat",
    "IntegrityManifest",
    "build_manifest",
    "changed_files",
    "document_content_hash",
    "find_manifest",
    "generation_time",
    "sha256_file",
    "verify_manifest",
    "write_manifest",
]
