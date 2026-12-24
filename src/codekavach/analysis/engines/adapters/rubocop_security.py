"""The rubocop-security adapter: RuboCop's Security department for Ruby (E15-02).

Owning epic: E15. RuboCop (MIT) runs as a separate process and is never loaded. Only the
Security cops run, from CodeKavach's own configuration (``data/rubocop/codekavach.yml``), passed
with ``--config`` and ``--only Security``. The repository's ``.rubocop.yml``, ``.rubocop_todo.yml``
and ``.rubocop`` (a file of extra command-line options) are hidden from the run, so a scanned
repository can neither switch a cop off nor ``require`` code into RuboCop.

RuboCop writes JSON. The report is converted to SARIF in memory and handed to ``ingest_sarif``;
the CWE of each cop comes from the fallback table (``data/cwe_fallback.toml``). The offence
messages are not read: each cop gets a fixed sentence (``TITLES``), so no text of the scanned
code reaches a candidate.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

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

ENGINE_ID: Final = "rubocop-security"
OUTPUT_FILE: Final = "rubocop.json"
CONFIG_FILE: Final = Path(__file__).resolve().parents[1] / "data" / "rubocop" / "codekavach.yml"
TITLES: Final[dict[str, str]] = {
    "Security/CompoundHash": "A hash method combines values in a way that collides easily.",
    "Security/Eval": "Code is evaluated from a string with eval.",
    "Security/IoMethods": "An IO class method can run a shell command when its path starts with |.",
    "Security/JSONLoad": "JSON.load can create arbitrary objects; JSON.parse is safer.",
    "Security/MarshalLoad": "Data is deserialised with Marshal.load, which can run arbitrary code.",
    "Security/Open": "Kernel#open can run a shell command when its argument starts with |.",
    "Security/YAMLLoad": "YAML.load can create arbitrary objects; YAML.safe_load is safer.",
}
# RuboCop gives every Security cop the "convention" severity, its default for a cop; a security
# offence is not a style remark, so it reads as a warning.
_LEVELS: Final = {
    "fatal": "error",
    "error": "error",
    "warning": "warning",
    "convention": "warning",
}

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="RuboCop (Security)",
    languages=frozenset({Language.RUBY}),
    tier=BuildTier.NO_BUILD,
    output_format="json",
    spdx_licence="MIT",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=True,
    homepage="https://docs.rubocop.org/rubocop/cops_security.html",
    config_filenames=(".rubocop.yml", ".rubocop_todo.yml", ".rubocop"),
    expect_exit_codes=frozenset({0, 1}),
    weight=1,
)


def _title(cop: str) -> str:
    """The fixed sentence of a cop; a cop added after this table gets its own name."""
    return TITLES.get(cop, f"RuboCop {cop} reported an offence.")


def _line(where: dict[str, Any], key: str) -> int | None:
    value = where.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _region(location: object) -> dict[str, int]:
    """The SARIF region of an offence; a missing or malformed location points at line 1."""
    where: dict[str, Any] = location if isinstance(location, dict) else {}
    start = _line(where, "start_line") or 1
    end = _line(where, "last_line") or start
    region = {"startLine": start, "endLine": max(start, end)}
    column = _line(where, "start_column")
    if column is not None:
        region["startColumn"] = column
    return region


def report_to_sarif(raw: bytes) -> bytes:
    """RuboCop's JSON report as a SARIF 2.1.0 log, for ``ingest_sarif``."""
    try:
        report = json.loads(raw)
    except ValueError as error:
        raise SarifFormatError(["the RuboCop report is not JSON"]) from error
    if not isinstance(report, dict) or not isinstance(report.get("files"), list):
        raise SarifFormatError(["the RuboCop report has no files list"])
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for entry in report["files"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise SarifFormatError(["a RuboCop file entry lacks its path"])
        for offence in entry.get("offenses") or []:
            if not isinstance(offence, dict) or not isinstance(offence.get("cop_name"), str):
                raise SarifFormatError(["a RuboCop offence lacks its cop name"])
            cop = offence["cop_name"]
            if not cop.startswith("Security/"):
                continue
            rules.setdefault(cop, {"id": cop, "shortDescription": {"text": _title(cop)}})
            region = _region(offence.get("location"))
            results.append(
                {
                    "ruleId": cop,
                    "level": _LEVELS.get(str(offence.get("severity", "")).lower(), "note"),
                    "message": {"text": _title(cop)},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": entry["path"]},
                                "region": region,
                            }
                        }
                    ],
                }
            )
    driver = {"name": "rubocop", "rules": [rules[key] for key in sorted(rules)]}
    log = {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}
    return json.dumps(log).encode("utf-8")


class RubocopSecurityAdapter(CliAdapter):
    """Adapter for RuboCop's Security department."""

    spec = SPEC
    executable = "rubocop"
    hint = "gem install rubocop"
    output_file = OUTPUT_FILE

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """CodeKavach's configuration, the Security cops only, JSON to the output directory."""
        return (
            [
                "--config",
                str(CONFIG_FILE),
                "--only",
                "Security",
                "--force-exclusion",
                "--ignore-disable-comments",
                "--cache",
                "false",
                "--format",
                "json",
                "--out",
                f"{OUTPUT_TOKEN}/{OUTPUT_FILE}",
            ],
            ["."],
        )

    def to_sarif(self, raw: bytes) -> bytes:
        """The JSON report as SARIF."""
        return report_to_sarif(raw)
