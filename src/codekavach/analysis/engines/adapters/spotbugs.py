"""The SpotBugs adapter: compiled Java with the Find Security Bugs plugin (E15-02).

Owning epic: E15. SpotBugs (LGPL-2.1) with Find Security Bugs (LGPL-3.0) runs as a separate
process and reads bytecode, never source: it analyses the class directories and archives that
``_build_inputs.find_bytecode_roots`` finds, with the archives under a dependency directory as its
auxiliary classpath. It belongs to the build tier, so it runs only when ``engines.allow_build``
is on; it never starts a build itself.

The probe needs both the ``spotbugs`` launcher and the Find Security Bugs jar in SpotBugs'
``plugin`` directory, which SpotBugs loads by itself. With no bytecode in the tree there is
nothing to run: ``build_invocation`` returns ``None`` and ``skip_note`` names the languages that
went unanalysed.
"""

import os
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from codekavach.analysis.engines.adapters._build_inputs import (
    build_allowed,
    find_bytecode_roots,
)
from codekavach.analysis.engines.adapters.cli_engine import CliAdapter
from codekavach.analysis.engines.adapters.common import executable_for, files_in
from codekavach.analysis.engines.base import (
    OUTPUT_TOKEN,
    BuildTier,
    DistributionMode,
    EngineProbe,
    EngineSpec,
)
from codekavach.config import Settings
from codekavach.core.models import Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "spotbugs-fsb"
OUTPUT_FILE: Final = "spotbugs.sarif"
PLUGIN_GLOB: Final = "findsecbugs-plugin*.jar"
DEPENDENCY_DIRS: Final = frozenset({"dependency", "lib", "libs", "WEB-INF"})

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="SpotBugs with Find Security Bugs",
    languages=frozenset({Language.JAVA, Language.KOTLIN}),
    tier=BuildTier.BUILD,
    output_format="sarif",
    spdx_licence="LGPL-2.1-or-later",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=False,
    homepage="https://find-sec-bugs.github.io/",
    config_filenames=("spotbugs-exclude.xml", "findbugs-exclude.xml"),
    expect_exit_codes=frozenset({0}),
    weight=3,
    obeys=r"\bSuppressFBWarnings\b",  # the compiler wrote it into the class files
)


def find_plugin(launcher: str) -> Path | None:
    """The Find Security Bugs jar in the plugin directory of the SpotBugs install, if any."""
    resolved = shutil.which(launcher)
    if resolved is None:
        return None
    plugins = Path(resolved).resolve().parent.parent / "plugin"
    found = sorted(plugins.glob(PLUGIN_GLOB)) if plugins.is_dir() else []
    return found[-1] if found else None


def split_roots(roots: Sequence[Path]) -> tuple[list[str], list[str]]:
    """``(targets, auxiliary)``: archives under a dependency directory go on the classpath."""
    targets: list[str] = []
    auxiliary: list[str] = []
    for root in roots:
        is_dependency = root.suffix == ".jar" and DEPENDENCY_DIRS & set(root.parts[:-1])
        (auxiliary if is_dependency else targets).append(root.as_posix())
    return targets, auxiliary


class SpotbugsAdapter(CliAdapter):
    """Adapter for SpotBugs with Find Security Bugs."""

    spec = SPEC
    executable = "spotbugs"
    hint = (
        "install SpotBugs (https://spotbugs.github.io/) and copy the Find Security Bugs jar "
        "into its plugin directory (needs a JRE)"
    )
    output_file = OUTPUT_FILE
    version_args = ("-version",)

    def probe(self, settings: Settings) -> EngineProbe:
        """Installed only when both SpotBugs and its Find Security Bugs plugin are present."""
        probe = super().probe(settings)
        if not probe.available:
            return probe
        if find_plugin(executable_for(settings, ENGINE_ID, self.executable)) is None:
            return EngineProbe(
                engine_id=ENGINE_ID,
                available=False,
                version=probe.version,
                path=probe.path,
                reason="the Find Security Bugs plugin is not in the SpotBugs plugin directory",
            )
        return probe

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """The bytecode under the root, dependency archives as the auxiliary classpath."""
        targets, auxiliary = split_roots(find_bytecode_roots(root))
        if not targets:
            return None
        options = ["-textui", "-effort:max", "-low", f"-sarif={OUTPUT_TOKEN}/{OUTPUT_FILE}"]
        if auxiliary:
            options += ["-auxclasspath", os.pathsep.join(auxiliary)]
        return options, targets

    def skip_note(self, root: Path, files: Sequence[SourceFile], settings: Settings) -> str | None:
        """The build gate's note, or that the tree held no compiled Java to analyse."""
        if not files_in(files, self.spec.languages) or not build_allowed(settings):
            return super().skip_note(root, files, settings)
        languages = ", ".join(sorted(language.value for language in self.spec.languages))
        return (
            f"{self.spec.name} did not run because the tree holds no compiled classes or "
            f"archives; {languages} code was not analysed at the bytecode level."
        )
