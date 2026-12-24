"""Check the files of a release against each other, and against who built them (E39-01).

Usage::

    python -m tools.release.verify DIR
    python -m tools.release.verify DIR --provenance FILE --repository OWNER/NAME

For the wheel and the source archive in DIR it checks that

* ``SHA256SUMS`` names the digest of the file;
* the bill of materials belongs to this file and lists every package the file says it needs;
* with ``--provenance``, the attestation that GitHub made names the digest of the file, and its
  signature is that of the release workflow of the repository. GitHub's own ``gh attestation
  verify`` checks the signature; without that command the check fails instead of being left out.

A digest alone shows that a download is complete. Only the signature shows who built the file.
"""

import argparse
import base64
import json
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass
from email.parser import Parser
from pathlib import Path
from typing import Final

from tools.release.build import MANIFEST, sha256

SBOM: Final = "codekavach.cdx.json"
WORKFLOW: Final = ".github/workflows/release.yml"


@dataclass(frozen=True)
class Check:
    """One check: its name, and what is wrong (empty when nothing is)."""

    name: str
    problem: str = ""


@dataclass(frozen=True)
class VerificationReport:
    """What was checked on one artefact."""

    artefact: str
    checks: tuple[Check, ...]

    @property
    def ok(self) -> bool:
        """Whether every check passed."""
        return not any(check.problem for check in self.checks)


def _required(artefact: Path) -> set[str]:
    """The packages that the metadata of the artefact names, for every extra."""
    if artefact.suffix == ".whl":
        with zipfile.ZipFile(artefact) as wheel:
            (name,) = (n for n in wheel.namelist() if n.endswith(".dist-info/METADATA"))
            text = wheel.read(name).decode("utf-8")
    else:
        with tarfile.open(artefact) as sdist:
            (member,) = (m for m in sdist if re.fullmatch(r"[^/]+/PKG-INFO", m.name))
            stream = sdist.extractfile(member)
            text = stream.read().decode("utf-8") if stream else ""
    found = set()
    for line in Parser().parsestr(text).get_all("Requires-Dist", []):
        matched = re.match(r"[A-Za-z0-9._-]+", line)
        if matched:
            found.add(re.sub(r"[-_.]+", "-", matched[0]).lower())
    return found - {"codekavach"}


def _digest(artefact: Path, manifest: Path) -> str:
    listed = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        listed[name] = digest
    if artefact.name not in listed:
        return f"{manifest.name} does not list it"
    return "" if listed[artefact.name] == sha256(artefact) else "the file is not the one listed"


def _coverage(artefact: Path, sbom: Path) -> str:
    data = json.loads(sbom.read_text(encoding="utf-8"))
    references = data["metadata"]["component"].get("externalReferences", [])
    digests = {h["content"] for ref in references for h in ref.get("hashes", [])}
    if sha256(artefact) not in digests:
        return "the bill of materials is for another file"
    listed = {re.sub(r"[-_.]+", "-", c["name"]).lower() for c in data["components"]}
    missing = sorted(_required(artefact) - listed)
    return f"the bill of materials lacks {', '.join(missing)}" if missing else ""


def _subject(artefact: Path, provenance: Path) -> str:
    """The attestations are Sigstore bundles, one JSON document for each line."""
    digests = set()
    for line in provenance.read_text(encoding="utf-8").splitlines():
        if line.strip():
            envelope = json.loads(line)["dsseEnvelope"]
            statement = json.loads(base64.b64decode(envelope["payload"]))
            digests |= {subject["digest"].get("sha256") for subject in statement["subject"]}
    return "" if sha256(artefact) in digests else "the attestation is for other files"


def _signature(artefact: Path, provenance: Path, repository: str) -> str:
    gh = shutil.which("gh")
    if gh is None:
        return "not checked: the command gh is not installed"
    command = [gh, "attestation", "verify", str(artefact), "--bundle", str(provenance)]
    command += ["--repo", repository, "--signer-workflow", f"{repository}/{WORKFLOW}"]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    return "" if done.returncode == 0 else f"refused: {done.stderr.strip()[-300:]}"


def verify(
    artefact: Path,
    *,
    manifest: Path,
    sbom: Path,
    provenance: Path | None = None,
    repository: str | None = None,
) -> VerificationReport:
    """Check one artefact; the signature is checked when ``provenance`` is given."""
    checks = [
        Check("digest", _digest(artefact, manifest)),
        Check("bill of materials", _coverage(artefact, sbom)),
    ]
    if provenance is not None:
        checks.append(Check("provenance", _subject(artefact, provenance)))
        problem = _signature(artefact, provenance, repository or "")
        checks.append(Check("signature", problem))
    return VerificationReport(artefact.name, tuple(checks))


def main(argv: Sequence[str] | None = None) -> int:
    """Check every artefact of a directory; 1 when a check fails or there is none."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--provenance", type=Path)
    parser.add_argument("--repository", help="OWNER/NAME on GitHub; needed with --provenance")
    args = parser.parse_args(argv)
    if args.provenance and not args.repository:
        parser.error("--provenance needs --repository")
    artefacts = [*args.directory.glob("*.whl"), *args.directory.glob("codekavach-*.tar.gz")]
    if not artefacts:
        sys.stderr.write(f"{args.directory} holds no wheel and no source archive\n")
        return 1
    ok = True
    for artefact in artefacts:
        report = verify(
            artefact,
            manifest=args.directory / MANIFEST,
            sbom=args.directory / SBOM,
            provenance=args.provenance,
            repository=args.repository,
        )
        ok = ok and report.ok
        for check in report.checks:
            state = f"FAIL  {check.problem}" if check.problem else "ok"
            sys.stdout.write(f"{report.artefact}  {check.name}: {state}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
