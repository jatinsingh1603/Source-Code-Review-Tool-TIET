"""The PMD adapter: PMD's Java security rules with SARIF output (E15-02).

Owning epic: E15. PMD runs as a separate process through its command-line distribution
(``pmd check``) and is never loaded into CodeKavach. Only the ``category/java/security.xml``
ruleset runs, named on the command line, so a repository's own ruleset is never read. PMD writes
SARIF; ``--relativize-paths-with .`` keeps the paths relative to the scanned tree, and
``--no-fail-on-violation`` makes the exit code mean completion.

The Java security category has two rules: ``HardCodedCryptoKey`` and ``InsecureCryptoIv``. PMD
puts no CWE in its SARIF, so both are mapped in the fallback table (``data/cwe_fallback.toml``).
A hard-coded key is a secret: the rule is tagged ``secret`` so its candidate takes the secret
path of redaction and triage, and PMD's message names no value.

PMD's licence is BSD-style with an acknowledgement clause, recorded as ``BSD-4-Clause``.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from codekavach.analysis.engines.adapters.cli_engine import CliAdapter
from codekavach.analysis.engines.base import (
    OUTPUT_TOKEN,
    BuildTier,
    DistributionMode,
    EngineSpec,
)
from codekavach.analysis.engines.sarif.errors import SarifFormatError
from codekavach.config import Settings
from codekavach.core.models import Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "pmd"
OUTPUT_FILE: Final = "pmd.sarif"
RULESET: Final = "category/java/security.xml"
SECRET_RULES: Final = frozenset({"HardCodedCryptoKey"})

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="PMD",
    languages=frozenset({Language.JAVA}),
    tier=BuildTier.NO_BUILD,
    output_format="sarif",
    spdx_licence="BSD-4-Clause",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=True,
    homepage="https://pmd.github.io/",
    expect_exit_codes=frozenset({0}),
    weight=1,
    silencers=((r"NOPMD", "_"), (r"@SuppressWarnings\b", "_")),
)


def tag_secret_rules(raw: bytes) -> bytes:
    """The SARIF log with the hard-coded key rule tagged ``secret``; other rules are unchanged."""
    try:
        log = json.loads(raw)
    except ValueError as error:
        raise SarifFormatError(["the PMD report is not JSON"]) from error
    if not isinstance(log, dict) or not isinstance(log.get("runs"), list):
        raise SarifFormatError(["the PMD report has no runs"])
    for run in log["runs"]:
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run, dict) else {}
        rules = driver.get("rules") if isinstance(driver, dict) else None
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict) or rule.get("id") not in SECRET_RULES:
                continue
            properties = rule.setdefault("properties", {})
            if not isinstance(properties, dict):
                raise SarifFormatError(["a PMD rule has malformed properties"])
            tags = properties.get("tags")
            tags = [tag for tag in tags if isinstance(tag, str)] if isinstance(tags, list) else []
            properties["tags"] = sorted({*tags, "secret"})
    return json.dumps(log).encode("utf-8")


class PmdAdapter(CliAdapter):
    """Adapter for PMD."""

    spec = SPEC
    executable = "pmd"
    hint = (
        "download the PMD binary distribution from https://pmd.github.io/ "
        "and put its bin directory on PATH (needs a JRE)"
    )
    output_file = OUTPUT_FILE

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """The security ruleset only, SARIF to the output directory, paths relative to the tree."""
        return (
            [
                "check",
                "--rulesets",
                RULESET,
                "--format",
                "sarif",
                "--report-file",
                f"{OUTPUT_TOKEN}/{OUTPUT_FILE}",
                "--relativize-paths-with",
                ".",
                "--no-cache",
                "--no-progress",
                "--no-fail-on-violation",
            ],
            ["--dir", "."],
        )

    def to_sarif(self, raw: bytes) -> bytes:
        """PMD's SARIF with the hard-coded key rule marked as a secret finding."""
        return tag_secret_rules(raw)
