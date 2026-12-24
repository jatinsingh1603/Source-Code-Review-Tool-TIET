"""The gosec adapter: the Go security checker (E15-02).

Owning epic: E15. gosec (Apache-2.0) runs as a separate process and writes SARIF; it is never
imported. It reads the Go module at the scan root (``./...``) and, with ``-no-fail``, exits zero
whenever the run completed, so the exit code means completion. ``-nosec`` makes it ignore
``#nosec`` comments, and files that call themselves generated are read too: neither the comment nor
the header may keep a finding out unseen.

Module graph. gosec's stronger rules need type information, which needs the module's packages.
A repository that vendors them (``vendor/modules.txt``) is read offline: the Go toolchain selects
``-mod=vendor`` by itself for any module declaring go 1.14 or later, so no flag is passed. Without
vendoring the sandbox has no network, package loading fails, and gosec carries on from the syntax
tree with whatever types it could resolve. That is the syntax-only mode; gosec has no separate
switch for it and a second run would see the same failure, so none is made. The fallback is
never silent: when the run's stderr shows a package-loading failure, every candidate carries
``properties["engine.degraded"] = "no_module_graph"`` and the stage adds a coverage note, so a
reader knows why Go recall is lower. Only a bounded tail of stderr is read, and only to match the
loader's fixed error phrases; none of it is copied into a candidate or a note.
"""

import re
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

ENGINE_ID: Final = "gosec"
OUTPUT_FILE: Final = "gosec.sarif"
DEGRADED_KEY: Final = "engine.degraded"
NO_MODULE_GRAPH: Final = "no_module_graph"
# How much of the end of stderr is read when looking for a loading failure.
STDERR_TAIL_BYTES: Final = 256 * 1024
# Fixed phrases of the Go package loader (and of gosec's own error summary) that mean the module
# graph could not be built. They are matched, never copied.
_LOAD_FAILURE: Final = re.compile(
    rb"cannot find module providing package"
    rb"|no required module provides package"
    rb"|missing go\.sum entry"
    rb"|module lookup disabled"
    rb"|could not import "
    rb"|cannot find package "
    rb"|Golang errors"
    rb"|dial tcp"
)

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="gosec",
    languages=frozenset({Language.GO}),
    tier=BuildTier.NO_BUILD,
    needs_build_inputs=True,
    output_format="sarif",
    spdx_licence="Apache-2.0",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=True,
    homepage="https://github.com/securego/gosec",
    config_filenames=(".gosec.json", "gosec.json"),
    expect_exit_codes=frozenset({0}),
    weight=2,
)


class GosecAdapter(CliAdapter):
    """Adapter for gosec."""

    spec = SPEC
    executable = "gosec"
    hint = "go install github.com/securego/gosec/v2/cmd/gosec@latest  (or: brew install gosec)"
    output_file = OUTPUT_FILE
    version_args = ("-version",)

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """Scan the module at the root; SARIF to the output directory; never fail the run."""
        return (
            [
                "-fmt=sarif",
                f"-out={OUTPUT_TOKEN}/{OUTPUT_FILE}",
                "-no-fail",
                "-quiet",
                "-nosec",
            ],
            ["./..."],
        )

    def parse(self, run: EngineRun, root: Path) -> Sequence[Candidate]:
        """The SARIF candidates, marked degraded when the module graph could not be loaded."""
        found = super().parse(run, root)
        if not module_graph_failed(run.stderr_path):
            return found
        return [mark_degraded(candidate) for candidate in found]


def module_graph_failed(stderr_path: Path | None) -> bool:
    """True when the end of the run's stderr shows a package-loading failure."""
    if stderr_path is None or not stderr_path.is_file():
        return False
    with stderr_path.open("rb") as handle:
        size = handle.seek(0, 2)
        handle.seek(max(0, size - STDERR_TAIL_BYTES))
        return _LOAD_FAILURE.search(handle.read()) is not None


def mark_degraded(candidate: Candidate) -> Candidate:
    """The candidate with the no-module-graph marker added to its properties."""
    merged = {**dict(candidate.properties), DEGRADED_KEY: NO_MODULE_GRAPH}
    return candidate.evolve(properties=tuple(sorted(merged.items())))
