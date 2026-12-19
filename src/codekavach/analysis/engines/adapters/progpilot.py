"""The Progpilot adapter: a second PHP taint analyser (E15-03).

Owning epic: E15. Progpilot (MIT) runs as a separate process (``progpilot`` or its phar) and prints
a JSON list of source-to-sink flows; it is never imported. It is off by default: upstream
maintenance is sporadic (``docs/research/INSIGHTS.md`` section 5.2), so Psalm's taint analysis is
the PHP engine that runs unless the operator enables this one.

The sources, sinks and sanitisers come from CodeKavach, never from the repository: the adapter
passes ``data/progpilot/configuration.yml``, which names CodeKavach's own JSON lists. Each flow
becomes a candidate whose taint path runs from the first source to the sink, through the common
SARIF code-flow conversion.

**No PHP_CodeSniffer adapter.** The PHP_CodeSniffer security ruleset is GPL-3.0 and unmaintained,
and the recorded verdict in ``docs/research/INSIGHTS.md`` section 5.2 is not to integrate it, so
there is no adapter and no stub for it; Psalm, Progpilot and Opengrep's PHP rules cover the ground.
"""

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from codekavach.analysis.engines.adapters.cli_engine import CliAdapter
from codekavach.analysis.engines.base import BuildTier, DistributionMode, EngineSpec
from codekavach.analysis.engines.sarif.errors import SarifFormatError
from codekavach.config import Settings
from codekavach.core.models import Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "progpilot"
OUTPUT_FILE: Final = "progpilot.json"
CONFIG_DIR: Final = Path(__file__).resolve().parents[1] / "data" / "progpilot"
_CWE: Final = re.compile(r"CWE_(\d{1,4})")

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="Progpilot",
    languages=frozenset({Language.PHP}),
    tier=BuildTier.NO_BUILD,
    output_format="json",
    spdx_licence="MIT",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=False,
    homepage="https://github.com/designsecurity/progpilot",
    expect_exit_codes=frozenset({0}),
    weight=2,
)


def _first(value: object) -> object:
    """Progpilot gives some source fields as one-element lists."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _location(path: object, line: object, column: object) -> dict[str, Any] | None:
    path, line, column = _first(path), _first(line), _first(column)
    if not isinstance(path, str) or not path or not isinstance(line, int) or line < 1:
        return None
    region: dict[str, int] = {"startLine": line}
    if isinstance(column, int) and column > 0:
        region["startColumn"] = column
    return {"physicalLocation": {"artifactLocation": {"uri": path}, "region": region}}


def flows_to_sarif(raw: bytes) -> bytes:
    """Progpilot's JSON list of flows as a SARIF log whose code flows run source to sink."""
    try:
        flows = json.loads(raw) if raw.strip() else []
    except (ValueError, RecursionError):
        raise SarifFormatError(["the Progpilot output is not valid JSON"]) from None
    if not isinstance(flows, list):
        raise SarifFormatError(["the Progpilot output is not a list of flows"])
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        sink = _location(flow.get("sink_file"), flow.get("sink_line"), flow.get("sink_column"))
        if sink is None:
            continue
        name = str(flow.get("vuln_name") or "taint")
        rule_id = f"progpilot.{name}"
        properties: dict[str, Any] = {"engine.analysis": "taint"}
        cwe = _CWE.search(str(flow.get("vuln_cwe") or ""))
        if cwe is not None:
            properties["cwe"] = int(cwe.group(1))
        source = _location(
            flow.get("source_file"), flow.get("source_line"), flow.get("source_column")
        )
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": "error",
            "message": {"text": f"Tainted data reaches a {name} sink"},
            "locations": [sink],
            "properties": properties,
        }
        if source is not None and source != sink:
            result["codeFlows"] = [
                {"threadFlows": [{"locations": [{"location": source}, {"location": sink}]}]}
            ]
        rules.setdefault(rule_id, {"id": rule_id, "name": name})
        results.append(result)
    log = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "progpilot", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(log).encode("utf-8")


class ProgpilotAdapter(CliAdapter):
    """Adapter for Progpilot."""

    spec = SPEC
    executable = "progpilot"
    hint = "download progpilot.phar from https://github.com/designsecurity/progpilot/releases"
    output_file = OUTPUT_FILE
    stdout_is_output = True

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """CodeKavach's configuration; the whole tree as the target."""
        return ([f"--configuration={CONFIG_DIR / 'configuration.yml'}"], ["."])

    def read_only_paths(self, settings: Settings) -> tuple[str, ...]:
        """The configuration directory the argument vector names."""
        return (str(CONFIG_DIR),)

    def to_sarif(self, raw: bytes) -> bytes:
        """The flows as SARIF."""
        return flows_to_sarif(raw)
