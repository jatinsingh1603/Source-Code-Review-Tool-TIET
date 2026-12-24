"""The clang-tidy adapter: Clang's security and bug-prone checks (E15-03).

Owning epic: E15. clang-tidy (Apache-2.0 WITH LLVM-exception) runs as a separate process; it is
never imported or linked. It is a build-tier engine: without a compilation database it cannot see
the include paths and macros a translation unit was built with, so the adapter plans no run and
the coverage notes name the missing database. The lexical and pattern engines (flawfinder,
cppcheck, opengrep) remain the floor for C and C++ when no database exists.

Only the security-relevant check groups run: ``clang-analyzer-security.*``, ``bugprone-*`` and
``cert-*``. The fixes file (``--export-fixes``, YAML) is the report: each diagnostic names a file
and a byte offset, which ``fixes_to_sarif`` turns into a SARIF region by reading that file from the
scan root. The YAML is untrusted and is read with ``yaml.safe_load`` under a size cap; the
replacements it suggests are never applied.

The compilation database is attacker-influenced data; see ``_compile_db`` for how its entries are
checked and rewritten. clang-tidy never reads it: the surviving files are passed as targets and
their checked include, define and standard flags after ``--`` (a fixed compilation database). A
CWE that the diagnostic message states (``CWE-119``) is taken over the adapter's own table.
"""

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import yaml

from codekavach.analysis.engines.adapters._compile_db import NO_DATABASE_REASON, database_for
from codekavach.analysis.engines.adapters.cli_engine import MAX_REPORT_BYTES, CliAdapter
from codekavach.analysis.engines.base import (
    OUTPUT_TOKEN,
    ROOT_TOKEN,
    BuildTier,
    DistributionMode,
    EngineRun,
    EngineSpec,
)
from codekavach.analysis.engines.sarif.errors import SarifFormatError
from codekavach.analysis.engines.sarif.ingest import IngestOptions, ingest_sarif
from codekavach.analysis.engines.sarif.locations import DEFAULT_MOUNTS
from codekavach.config import Settings
from codekavach.core.models import Candidate, Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "clang-tidy"
OUTPUT_FILE: Final = "clang-tidy.yaml"
CHECKS: Final = "-*,clang-analyzer-security.*,bugprone-*,cert-*"
_CWE_IN_TEXT: Final = re.compile(r"\bCWE-(\d{1,4})\b")
_LEVELS: Final = {"Error": "error", "Warning": "warning", "Remark": "note"}
_CWE_BY_CHECK: Final = {
    "clang-analyzer-security.insecureAPI.strcpy": 120,
    "clang-analyzer-security.insecureAPI.gets": 242,
    "clang-analyzer-security.insecureAPI.rand": 338,
    "clang-analyzer-security.insecureAPI.vfork": 676,
    "clang-analyzer-security.FloatLoopCounter": 682,
    "cert-err33-c": 252,
    "cert-msc30-c": 338,
    "cert-msc50-cpp": 338,
    "cert-env33-c": 78,
    "cert-str34-c": 704,
    "bugprone-not-null-terminated-result": 170,
    "bugprone-sizeof-expression": 467,
    "bugprone-signed-char-misuse": 194,
    "bugprone-use-after-move": 416,
}

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="clang-tidy",
    languages=frozenset({Language.C, Language.CPP}),
    tier=BuildTier.BUILD,
    output_format="text",
    spdx_licence="Apache-2.0 WITH LLVM-exception",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=True,
    homepage="https://clang.llvm.org/extra/clang-tidy/",
    config_filenames=(".clang-tidy",),
    expect_exit_codes=frozenset({0, 1}),
    weight=4,
    silencers=((r"\bNOLINT", "_"),),
)


def _relative(path: str, root: Path) -> str | None:
    """``path`` relative to the scan root, for a path the engine wrote inside it."""
    text = path.replace("\\", "/")
    for base in (root.resolve().as_posix(), root.as_posix(), *DEFAULT_MOUNTS):
        prefix = base.rstrip("/") + "/"
        if text.startswith(prefix):
            return text[len(prefix) :]
    return None if text.startswith("/") else text


def _region(root: Path, relative: str, offset: int) -> dict[str, int]:
    """The line and column of byte ``offset`` in ``relative``; line 1 when it cannot be read."""
    try:
        target = (root / relative).resolve()
        target.relative_to(root.resolve())
        data = target.read_bytes()[: max(offset, 0)]
    except (OSError, ValueError):
        return {"startLine": 1}
    line = data.count(b"\n") + 1
    column = len(data) - (data.rfind(b"\n") + 1) + 1
    return {"startLine": line, "startColumn": column}


def fixes_to_sarif(raw: bytes, root: Path) -> bytes:
    """A clang-tidy ``--export-fixes`` YAML document as a SARIF 2.1.0 log."""
    try:
        document = yaml.safe_load(raw.decode("utf-8", errors="replace"))
    except yaml.YAMLError:
        raise SarifFormatError(["the clang-tidy fixes file is not valid YAML"]) from None
    if document is None:
        document = {"Diagnostics": []}
    if not isinstance(document, dict) or not isinstance(document.get("Diagnostics", []), list):
        raise SarifFormatError(["the clang-tidy fixes file has no Diagnostics list"])
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in document.get("Diagnostics", []):
        if not isinstance(item, dict):
            continue
        name = item.get("DiagnosticName")
        message = item.get("DiagnosticMessage")
        if not isinstance(name, str) or not isinstance(message, dict):
            continue
        path, offset = message.get("FilePath"), message.get("FileOffset")
        if not isinstance(path, str) or not path or not isinstance(offset, int):
            continue
        relative = _relative(path, root)
        if relative is None:
            continue
        text = str(message.get("Message") or name)
        properties: dict[str, Any] = {"engine.analysis": "path-sensitive"}
        stated = _CWE_IN_TEXT.search(text)
        if stated is not None:
            properties["cwe"] = int(stated.group(1))
        elif name in _CWE_BY_CHECK:
            properties["cwe"] = _CWE_BY_CHECK[name]
        rules.setdefault(name, {"id": name, "name": name})
        results.append(
            {
                "ruleId": name,
                "level": _LEVELS.get(str(item.get("Level", "Warning")), "warning"),
                "message": {"text": text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": relative},
                            "region": _region(root, relative, offset),
                        }
                    }
                ],
                "properties": properties,
            }
        )
    log = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "clang-tidy", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(log).encode("utf-8")


class ClangTidyAdapter(CliAdapter):
    """Adapter for clang-tidy."""

    spec = SPEC
    executable = "clang-tidy"
    hint = "apt install clang-tidy  (the project needs a compile_commands.json)"
    output_file = OUTPUT_FILE

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """The security check groups over the checked files, with the database's checked flags."""
        database = database_for(root, settings, self.spec.id)
        if database is None:
            return None
        return (
            [
                f"--checks={CHECKS}",
                f"--export-fixes={OUTPUT_TOKEN}/{OUTPUT_FILE}",
                "--quiet",
                *(f"{ROOT_TOKEN}/{file}" for file in database.files),
                "--",
                *database.flags,
            ],
            [],
        )

    def skip_note(self, root: Path, files: Sequence[SourceFile], settings: Settings) -> str | None:
        """The build gate's note, else the missing compilation database."""
        note = super().skip_note(root, files, settings)
        if note is not None or not files:
            return note
        if database_for(root, settings, self.spec.id) is None:
            return f"{self.spec.name} did not run: {NO_DATABASE_REASON}."
        return None

    def parse(self, run: EngineRun, root: Path) -> Sequence[Candidate]:
        """Candidates from the fixes file; regions are computed from the files under ``root``."""
        if run.output_path is None:
            # clang-tidy writes no fixes file when it found nothing to report.
            return []
        if run.output_path.stat().st_size > MAX_REPORT_BYTES:
            raise SarifFormatError(["the clang-tidy report is too large"])
        return ingest_sarif(
            fixes_to_sarif(run.output_path.read_bytes(), root),
            engine_id=self.spec.id,
            root=root,
            engine_version=run.version or None,
            options=IngestOptions(default_kind=self.spec.default_kind),
        )
