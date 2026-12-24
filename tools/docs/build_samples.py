"""Rebuild the sample reports in ``docs/samples/kavachbank`` with the current renderers (#353).

Usage::

    uv run python tools/docs/build_samples.py [--out DIR]

It does what a client does: ``codekavach scan`` on a copy of the KavachBank sample and
``codekavach report`` in every format, with the offline ``mock`` provider, so it needs no key and
sends nothing. The answer key of the sample is left out of the scanned copy and given to
``--terms``.
The new files replace the old ones only when every format was written.
"""

import argparse
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final

ROOT: Final = Path(__file__).resolve().parents[2]
FIXTURE: Final = ROOT / "fixtures" / "kavachbank"
SAMPLES: Final = ROOT / "docs" / "samples" / "kavachbank"
CLIENT: Final = "Example Client"
FILES: Final = {
    "html": "report.html",
    "pdf": "report.pdf",
    "docx": "report.docx",
    "sarif": "report.sarif",
    "json": "report.json",
    "csv": "report.csv",
    "xlsx": "report.xlsx",
    "markdown": "report.md",
    "compliance": "report.compliance.html",
}
MANIFEST: Final = ("report.manifest.json", "SHA256SUMS")


def _codekavach(arguments: Sequence[str], project: Path, env: dict[str, str]) -> None:
    command = [sys.executable, "-m", "codekavach", *arguments]
    subprocess.run(command, cwd=project, env=env, check=True)


def build(out: Path) -> None:
    """Scan the sample and put its reports, their manifest and the checksums in ``out``."""
    with tempfile.TemporaryDirectory(prefix="codekavach-samples-") as name:
        work = Path(name)
        project, reports = work / "KavachBank", work / "reports"
        shutil.copytree(
            FIXTURE, project, ignore=shutil.ignore_patterns("ground-truth", "cassettes")
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith("CODEKAVACH_")}
        env |= {
            "CODEKAVACH_HOME": str(work / "home"),
            "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
            "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": "env:SAMPLE_VAULT_PASSPHRASE",
            "SAMPLE_VAULT_PASSPHRASE": secrets.token_hex(24),
        }
        _codekavach(["scan", ".", "--provider", "mock", "--fail-on", "none"], project, env)
        _codekavach(
            ["report", ".", "--format", ",".join(FILES), "--client", CLIENT, "--fail-fast",
             "--terms", str(FIXTURE / "ground-truth" / "terms.txt"), "--output-dir", str(reports)],
            project, env,
        )  # fmt: skip
        wanted = (*FILES.values(), *MANIFEST)
        missing = [file for file in wanted if not (reports / file).is_file()]
        if missing:
            raise SystemExit(f"not written: {', '.join(missing)}; the samples are unchanged")
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        for file in wanted:
            shutil.copyfile(reports / file, out / file)


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=SAMPLES)
    build(parser.parse_args(argv).out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
