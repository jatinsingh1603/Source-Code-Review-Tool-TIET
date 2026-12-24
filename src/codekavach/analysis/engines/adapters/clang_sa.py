"""The Clang Static Analyzer adapter: path-sensitive C and C++ analysis (E15-03).

Owning epic: E15. The Clang Static Analyzer (Apache-2.0 WITH LLVM-exception) runs as a separate
process (``clang --analyze``); it is never imported or linked. It is the deeper and slower of the
two Clang-family engines: it follows paths through a function, where clang-tidy's other groups
look at one statement. Like clang-tidy it is build-tier and needs a compilation database, checked
and rewritten by ``_compile_db``; without one the lexical and pattern engines remain the floor.

The analyser writes one plist file per translation unit into its working directory, which is the
engine's private output directory; the source is read from the read-only view by ``ROOT_TOKEN``
paths. The ``security`` checker family is enabled on top of Clang's defaults. Each plist is parsed
with ``plistlib`` under a size cap; the bug path of a diagnostic becomes a SARIF code flow.

**Deviation from E15-03.** The issue asks for CodeChecker when it is installed. CodeChecker reads a
compilation database from disk, and the database names the client's original paths, not the
sandbox's read-only view, so it cannot be pointed at the view without writing a rewritten database
into it. The analyser's own plist output carries the same diagnostics, so CodeChecker is not used.
Two translation units with the same base name write the same plist name; the last one wins.
"""

import json
import plistlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from codekavach.analysis.engines.adapters._compile_db import NO_DATABASE_REASON, database_for
from codekavach.analysis.engines.adapters.clang_tidy import _CWE_IN_TEXT, _relative
from codekavach.analysis.engines.adapters.cli_engine import MAX_REPORT_BYTES, CliAdapter
from codekavach.analysis.engines.base import (
    OUTPUT_TOKEN,
    ROOT_TOKEN,
    BuildTier,
    DistributionMode,
    EngineInvocation,
    EngineRun,
    EngineSpec,
)
from codekavach.analysis.engines.sarif.errors import SarifFormatError
from codekavach.analysis.engines.sarif.ingest import IngestOptions, ingest_sarif
from codekavach.config import Settings
from codekavach.core.models import Candidate, Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "clang-sa"
MAX_PLISTS: Final = 5000

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="Clang Static Analyzer",
    languages=frozenset({Language.C, Language.CPP}),
    tier=BuildTier.BUILD,
    output_format="xml",
    spdx_licence="Apache-2.0 WITH LLVM-exception",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=True,
    homepage="https://clang-analyzer.llvm.org/",
    expect_exit_codes=frozenset({0, 1}),
    weight=6,
    silencers=((r"\b(?:clang|gsl)::suppress\b", "_"),),
)


def _location(diagnostic_files: Sequence[str], where: dict[str, Any], root: Path) -> dict[str, Any]:
    index = where.get("file", 0)
    path = (
        diagnostic_files[index]
        if isinstance(index, int) and 0 <= index < len(diagnostic_files)
        else ""
    )
    relative = _relative(path, root) or path
    region: dict[str, int] = {"startLine": max(int(where.get("line", 1) or 1), 1)}
    column = where.get("col")
    if isinstance(column, int) and column > 0:
        region["startColumn"] = column
    return {"physicalLocation": {"artifactLocation": {"uri": relative}, "region": region}}


def plists_to_sarif(documents: Sequence[bytes], root: Path) -> bytes:
    """Clang analyser plist documents as one SARIF 2.1.0 log; the bug path is a code flow."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for raw in documents:
        if b"<!DOCTYPE" in raw[:512] and b"<!ENTITY" in raw:
            raise SarifFormatError(["a Clang analyser plist declares entities"])
        try:
            document = plistlib.loads(raw)
        except (plistlib.InvalidFileException, ValueError, OverflowError):
            raise SarifFormatError(["a Clang analyser plist is not readable"]) from None
        if not isinstance(document, dict):
            continue
        files = [str(item) for item in document.get("files", []) if isinstance(item, str)]
        for diagnostic in document.get("diagnostics", []):
            if not isinstance(diagnostic, dict) or not isinstance(diagnostic.get("location"), dict):
                continue
            name = str(diagnostic.get("check_name") or diagnostic.get("type") or "clang-sa")
            text = str(diagnostic.get("description") or name)
            properties: dict[str, Any] = {"engine.analysis": "path-sensitive"}
            stated = _CWE_IN_TEXT.search(text)
            if stated is not None:
                properties["cwe"] = int(stated.group(1))
            steps = [
                {"location": _location(files, event["location"], root)}
                for event in diagnostic.get("path", [])
                if isinstance(event, dict)
                and event.get("kind") == "event"
                and isinstance(event.get("location"), dict)
            ]
            result: dict[str, Any] = {
                "ruleId": name,
                "level": "warning",
                "message": {"text": text},
                "locations": [_location(files, diagnostic["location"], root)],
                "properties": properties,
            }
            if len(steps) >= 2:
                result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
            rules.setdefault(name, {"id": name, "name": name})
            results.append(result)
    log = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "clang-sa", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(log).encode("utf-8")


class ClangSaAdapter(CliAdapter):
    """Adapter for the Clang Static Analyzer."""

    spec = SPEC
    executable = "clang"
    hint = "apt install clang  (the project needs a compile_commands.json)"
    output_file = "-"  # unused: the analyser writes one plist per file; see ``parse``

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """``--analyze`` with plist output over the checked files and flags."""
        database = database_for(root, settings, self.spec.id)
        if database is None:
            return None
        return (
            [
                "--analyze",
                "--analyzer-output",
                "plist",
                "-Xanalyzer",
                "-analyzer-checker=security",
                "-Xanalyzer",
                "-analyzer-checker=security.insecureAPI.strcpy",
                *database.flags,
                *(f"{ROOT_TOKEN}/{file}" for file in database.files),
            ],
            [],
        )

    def build_invocation(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> EngineInvocation | None:
        """Run in the output directory, where the analyser writes its plist files."""
        invocation = super().build_invocation(root, files, settings)
        if invocation is None:
            return None
        return EngineInvocation(
            argv=invocation.argv,
            workdir=OUTPUT_TOKEN,
            expect_exit_codes=invocation.expect_exit_codes,
            read_only_paths=invocation.read_only_paths,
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
        """Candidates from the plist files next to the run's captured output."""
        anchor = run.output_path or run.stdout_path or run.stderr_path
        if anchor is None:
            raise SarifFormatError(["the Clang analyser run left no output directory"])
        directory = anchor if anchor.is_dir() else anchor.parent
        documents: list[bytes] = []
        total = 0
        for path in sorted(directory.glob("*.plist"))[:MAX_PLISTS]:
            total += path.stat().st_size
            if total > MAX_REPORT_BYTES:
                raise SarifFormatError(["the Clang analyser reports are too large"])
            documents.append(path.read_bytes())
        return ingest_sarif(
            plists_to_sarif(documents, root),
            engine_id=self.spec.id,
            root=root,
            engine_version=run.version or None,
            options=IngestOptions(default_kind=self.spec.default_kind),
        )
