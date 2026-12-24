"""The mobsfscan adapter: Android security patterns in Java and Kotlin, with SARIF output (E15-02).

Owning epic: E15. mobsfscan (LGPL-3.0) runs as a separate process, is told to apply its Android
rules only, and writes SARIF. Its findings describe Android platform misuse (WebView settings,
exported components, insecure storage), so each candidate is marked
``engine.domain = android`` for the report and the triage prompt to tell them apart.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Final

from codekavach.analysis.engines.adapters.cli_engine import CliAdapter
from codekavach.analysis.engines.base import (
    OUTPUT_TOKEN,
    BuildTier,
    DistributionMode,
    EngineRun,
    EngineSpec,
)
from codekavach.config import Settings
from codekavach.core.models import Candidate, Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "mobsfscan"
OUTPUT_FILE: Final = "mobsfscan.sarif"
DOMAIN_PROPERTY: Final = ("engine.domain", "android")

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="mobsfscan",
    languages=frozenset({Language.JAVA, Language.KOTLIN}),
    tier=BuildTier.NO_BUILD,
    output_format="sarif",
    spdx_licence="LGPL-3.0-or-later",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=False,
    homepage="https://github.com/MobSF/mobsfscan",
    config_filenames=(".mobsf",),
    expect_exit_codes=frozenset({0, 1}),
    weight=2,
    min_memory_mb=16384,
    silencers=((r"mobsf-ignore", "_"), (r"(?i:\bnosem(?:grep)?\b)", "_")),
)


class MobsfscanAdapter(CliAdapter):
    """Adapter for mobsfscan."""

    spec = SPEC
    executable = "mobsfscan"
    hint = "pip install mobsfscan"
    output_file = OUTPUT_FILE

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """Android rules only, SARIF to the output directory, no parallel worker pool."""
        return (
            [
                "--type",
                "android",
                "--sarif",
                "-o",
                f"{OUTPUT_TOKEN}/{OUTPUT_FILE}",
                "-mp",
                "thread",
            ],
            ["."],
        )

    def parse(self, run: EngineRun, root: Path) -> Sequence[Candidate]:
        """The SARIF candidates, each marked as an Android-domain finding."""
        key, value = DOMAIN_PROPERTY
        return [
            candidate.evolve(
                properties=tuple(sorted({**dict(candidate.properties), key: value}.items()))
            )
            for candidate in super().parse(run, root)
        ]
