"""The Security Code Scan adapter: a C# cross-check, not a current tool (E15-02).

Owning epic: E15. Security Code Scan (LGPL-3.0) runs as its standalone runner
(``security-scan``) on a solution or project and writes SARIF. The project has had no commits
since 2022: it is off by default, it is a cross-check beside the .NET analysers only, and its
manifest row carries ``unmaintained_since`` so the report's tools appendix says it must not be
presented as current. Loading a project evaluates its MSBuild files, which can run the
project's own code, so it is a build-tier engine and runs only when ``engines.allow_build`` is on.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Final

from codekavach.analysis.engines.adapters._build_inputs import find_project_files
from codekavach.analysis.engines.adapters.cli_engine import CliAdapter
from codekavach.analysis.engines.base import (
    OUTPUT_TOKEN,
    BuildTier,
    DistributionMode,
    EngineSpec,
)
from codekavach.config import Settings
from codekavach.core.models import Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "security-code-scan"
OUTPUT_FILE: Final = "security-code-scan.sarif"
TARGET_SUFFIXES: Final = (".sln", ".csproj")

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="Security Code Scan",
    languages=frozenset({Language.CSHARP}),
    tier=BuildTier.BUILD,
    output_format="sarif",
    spdx_licence="LGPL-3.0-or-later",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=False,
    homepage="https://security-code-scan.github.io/",
    config_filenames=("SecurityCodeScan.config.yml", "SecurityCodeScan.yml"),
    expect_exit_codes=frozenset({0}),
    weight=3,
    silencers=(
        (r"#[ \t]*pragma[ \t]+warning[ \t]+disable(?=[^\r\n]*\bSCS)", "restore"),
        (r"\bSuppressMessage(?:Attribute)?\s*\(\s*\"[^\"\r\n]*\"\s*,\s*\"SCS", "_"),
    ),
    # Without a rule id it is about every warning, and some builds do not survive those.
    obeys=r"#[ \t]*pragma[ \t]+warning[ \t]+disable[ \t]*(?://[^\r\n]*)?(?=[\r\n]|\Z)",
)


class SecurityCodeScanAdapter(CliAdapter):
    """Adapter for Security Code Scan's standalone runner."""

    spec = SPEC
    executable = "security-scan"
    hint = "dotnet tool install --global security-scan  (unmaintained since 2022; cross-check only)"
    output_file = OUTPUT_FILE

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """The first solution, else the first project; SARIF to the output directory."""
        found = [path for path in find_project_files(root) if path.suffix in TARGET_SUFFIXES]
        if not found:
            return None
        target = sorted(found, key=lambda path: (path.suffix != ".sln", path.as_posix()))[0]
        return ([target.as_posix(), f"--export={OUTPUT_TOKEN}/{OUTPUT_FILE}"], [])
