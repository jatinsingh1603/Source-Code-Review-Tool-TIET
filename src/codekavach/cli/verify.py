"""``codekavach verify``: check a report bundle or a privacy attestation somebody handed over.

Owning epic: E31 (E31-04).

The input is a folder with ``report.manifest.json``, that file, or the ``attestation.json`` of the
server. It may come from anybody: names that leave the folder count as changed files, and nothing
of its content is printed except file names and key ids. No project, configuration or network is
needed, so an auditor can run it on a machine that never scanned anything. Exit 3 when something
was changed or was signed by another key; an unsigned document passes with a warning, unless
``--public-key`` was given.
"""

import contextlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Final

import typer

from codekavach.cli.errors import PrivacyBlockError, UsageError
from codekavach.cli.output import get_output

if TYPE_CHECKING:
    from rich.console import Console

    from codekavach.report.signature import SignatureCheck

MAX_DOCUMENT_BYTES: Final = 32 * 1024 * 1024
SIGNATURE_WORDS: Final = {
    "confirmed": "signature valid, made with the public key you gave",
    "consistent": "signature valid; who holds the key is not confirmed",
    "unsigned": "not signed",
    "other_key": "signed with another key than the one you gave",
    "invalid": "the signature does not fit: the document was changed after signing",
}


@dataclass
class Verification:
    """What was found about one document."""

    kind: str
    path: Path
    signature: "SignatureCheck"
    changed: list[str] = field(default_factory=list)
    unlisted: list[str] = field(default_factory=list)
    checked: int = 0
    digest_ok: bool | None = None
    ledger_head_hash: str | None = None

    def failure(self, key_given: bool) -> tuple[str, str] | None:
        """``(code, message)`` of the most serious problem, or ``None``."""
        if self.signature.state in {"invalid", "other_key"}:
            return "signature_invalid", SIGNATURE_WORDS[self.signature.state]
        if self.changed:
            names = ", ".join(self.changed[:5])
            return "report_changed", f"missing or changed since the manifest was written: {names}"
        if self.digest_ok is False:
            return "digest_mismatch", "the attestation does not have the digest it states"
        if key_given and self.signature.state == "unsigned":
            return "not_signed", "a public key was given, and the document is not signed"
        return None


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Two members of one name: readers disagree on which counts, so what was signed is unclear.
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a member occurs twice")
    return found


def _read(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_DOCUMENT_BYTES + 1)
    except OSError:
        raise UsageError(f"cannot be read: {path}", code="target_not_found") from None
    document: Any = None
    if len(raw) <= MAX_DOCUMENT_BYTES:
        with contextlib.suppress(ValueError, RecursionError):
            document = json.loads(raw, object_pairs_hook=_no_duplicates)
    if not isinstance(document, dict):
        raise UsageError(f"not a report manifest or an attestation: {path}", code="not_verifiable")
    return document


def verify_path(target: Path, public_key: bytes | None) -> Verification:
    """Check the bundle or document at ``target``.

    Raises:
        UsageError: there is nothing to check at ``target``.
    """
    from codekavach.report.render.manifest import (  # noqa: PLC0415
        SUMS_NAME,
        changed_files,
        find_manifest,
    )
    from codekavach.report.signature import check  # noqa: PLC0415

    path = find_manifest(target) if target.is_dir() else target
    if not path.is_file():
        raise UsageError(f"no report manifest or attestation at {target}", code="target_not_found")
    document = _read(path)
    signature = check(document, public_key)
    if isinstance(document.get("attestation"), dict):
        from codekavach.privacy.attestation import api_digest  # noqa: PLC0415

        head = document.get("ledger_head_hash")
        return Verification(
            "attestation",
            path,
            signature,
            digest_ok=api_digest(document["attestation"]) == document.get("digest"),
            ledger_head_hash=head if isinstance(head, str) else None,
        )
    files = document.get("files")
    if (
        not isinstance(files, list)
        or not files
        or not all(
            isinstance(item, dict) and isinstance(item.get("file"), str) and "sha256" in item
            for item in files
        )
    ):
        raise UsageError(f"not a report manifest or an attestation: {path}", code="not_verifiable")
    listed = {item["file"] for item in files} | {path.name, SUMS_NAME}
    head = document.get("ledger_head_hash")
    return Verification(
        "report",
        path,
        signature,
        changed=changed_files(path.parent, document),
        unlisted=sorted(p.name for p in path.parent.iterdir() if p.name not in listed),
        checked=len(files),
        ledger_head_hash=head if isinstance(head, str) else None,
    )


def _render(found: Verification) -> "list[str]":
    lines = [f"{found.kind}: {found.path.name}"]
    if found.kind == "report":
        lines.append(f"files: {found.checked} listed, {len(found.changed)} missing or changed")
    else:
        lines.append(f"digest: {'recomputes' if found.digest_ok else 'does not recompute'}")
    lines.append(f"signature: {SIGNATURE_WORDS[found.signature.state]}")
    if found.signature.key_id:
        lines.append(f"key id: {found.signature.key_id}")
    if found.ledger_head_hash:
        lines.append(f"ledger head: {found.ledger_head_hash}")
    return lines


def verify_command(
    ctx: typer.Context,
    target: Annotated[
        Path, typer.Argument(help="Report folder, report.manifest.json or attestation.json.")
    ],
    public_key: Annotated[
        Path | None,
        typer.Option(
            "--public-key",
            help="Ed25519 public key (PEM) of the signer, received by another route than the "
            "report; the check then fails for any other key and for an unsigned document.",
        ),
    ] = None,
) -> None:
    """Check the files and the signature of a report or an attestation you received."""
    from codekavach.report.signature import SigningKeyError, load_public_key  # noqa: PLC0415

    try:
        key = None if public_key is None else load_public_key(public_key)
    except SigningKeyError as error:
        raise UsageError(str(error), code="public_key_unusable") from None
    found = verify_path(target, key)
    out = get_output(ctx)
    if found.signature.state == "unsigned":
        out.warn(
            "not_signed",
            "nothing here proves who wrote this: whoever changed it could write it anew",
        )
    elif found.signature.state == "consistent":
        out.warn(
            "signer_not_confirmed",
            "compare the key id with the one the signer gave you, or use --public-key",
        )
    if found.unlisted:
        names = ", ".join(found.unlisted[:5])
        out.warn("files_not_listed", f"in the folder, and not covered by the manifest: {names}")

    def human(console: "Console") -> None:
        for line in _render(found):
            console.print(line, markup=False, soft_wrap=True)

    out.result(
        {
            "kind": found.kind,
            "files_checked": found.checked,
            "changed": found.changed,
            "not_listed": found.unlisted,
            "digest_ok": found.digest_ok,
            "signature": found.signature.state,
            "key_id": found.signature.key_id,
            "ledger_head_hash": found.ledger_head_hash,
        },
        human=human,
    )
    failure = found.failure(public_key is not None)
    if failure is not None:
        code, message = failure
        raise PrivacyBlockError(message, code=code)
