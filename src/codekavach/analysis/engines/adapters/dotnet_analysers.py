"""The .NET analysers adapter: the Roslyn security rules through a sandboxed build (E15-02).

Owning epic: E15. The .NET SDK (MIT) builds the project inside the sandbox with the analysers on
and writes the diagnostics as SARIF 2.1 through the ``ErrorLog`` property. The rules come from
CodeKavach's own rule set (``data/dotnet/codekavach.ruleset``: CA2100, CA3xxx and CA5xxx), and
the repository's ``.editorconfig`` and ``.globalconfig`` are hidden from the run.

A build runs the project's own MSBuild targets, so this is a build-tier engine: it runs only when
``engines.allow_build`` is on. The sandbox has no network, so packages are never restored: the
build passes ``--no-restore``, and a project whose packages were not restored beforehand
(``obj/project.assets.json`` missing) gets no run and a coverage note saying why, rather than a
build error.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Final

from codekavach.analysis.engines.adapters._build_inputs import build_allowed, find_project_files
from codekavach.analysis.engines.adapters.cli_engine import CliAdapter
from codekavach.analysis.engines.adapters.common import files_in
from codekavach.analysis.engines.base import (
    OUTPUT_TOKEN,
    BuildTier,
    DistributionMode,
    EngineSpec,
)
from codekavach.config import Settings
from codekavach.core.models import Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "dotnet-analysers"
OUTPUT_FILE: Final = "dotnet.sarif"
RULESET: Final = Path(__file__).resolve().parents[1] / "data" / "dotnet" / "codekavach.ruleset"
PROJECT_SUFFIXES: Final = (".csproj",)
ASSETS: Final = Path("obj") / "project.assets.json"

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name=".NET analysers",
    languages=frozenset({Language.CSHARP}),
    tier=BuildTier.BUILD,
    output_format="sarif",
    spdx_licence="MIT",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=True,
    homepage="https://learn.microsoft.com/dotnet/fundamentals/code-analysis/overview",
    config_filenames=(".editorconfig", ".globalconfig", "*.ruleset", "Directory.Build.rsp"),
    expect_exit_codes=frozenset({0, 1}),
    weight=4,
)


def projects(root: Path) -> list[Path]:
    """The C# project files under ``root``, relative and sorted."""
    return [path for path in find_project_files(root) if path.suffix in PROJECT_SUFFIXES]


def unrestored(root: Path, found: Sequence[Path]) -> list[Path]:
    """The projects of ``found`` whose packages were not restored before the scan."""
    return [path for path in found if not (root / path.parent / ASSETS).is_file()]


class DotnetAnalysersAdapter(CliAdapter):
    """Adapter for the .NET analysers."""

    spec = SPEC
    executable = "dotnet"
    hint = "install the .NET SDK (https://dot.net) and restore the project's packages first"
    output_file = OUTPUT_FILE

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """One build of the first restored project, analysers on, SARIF to the output directory."""
        found = projects(root)
        if not found or unrestored(root, found):
            return None
        return (
            [
                "build",
                "--no-restore",
                "--nologo",
                "-p:RunAnalyzersDuringBuild=true",
                "-p:EnableNETAnalyzers=true",
                "-p:TreatWarningsAsErrors=false",
                f"-p:CodeAnalysisRuleSet={RULESET}",
                f"-p:ErrorLog={OUTPUT_TOKEN}/{OUTPUT_FILE}%2Cversion%3D2.1",
            ],
            [found[0].as_posix()],
        )

    def skip_note(self, root: Path, files: Sequence[SourceFile], settings: Settings) -> str | None:
        """The build gate's note, or why the project could not be built offline."""
        if not files_in(files, self.spec.languages) or not build_allowed(settings):
            return super().skip_note(root, files, settings)
        found = projects(root)
        if not found:
            return f"{self.spec.name} did not run because the tree has no .csproj project file."
        missing = unrestored(root, found)
        if missing:
            return (
                f"{self.spec.name} did not run because the packages of {missing[0].as_posix()} "
                "are not restored and the sandbox has no network; run `dotnet restore` before "
                "the scan."
            )
        return None
