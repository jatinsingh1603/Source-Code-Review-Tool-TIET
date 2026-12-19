"""The Joern adapter: data-flow queries over a code property graph (E15-03).

Owning epic: E15. Joern (Apache-2.0) runs as a separate JVM process; it is never imported. It is
heavyweight (a long start-up and a large heap), so it is off by default, the manifest gives it its
own wall-clock ceiling and a high scheduler weight, and its spec reserves memory so the scheduler
does not oversubscribe. It is exempt from the 200 ms adapter-overhead budget; a scan that hits its
ceiling records a coverage note through the scheduler's timeout path.

The queries are CodeKavach's own (``data/joern/taint.sc``), passed explicitly with
``--script``, so nothing under another licence is redistributed and the repository cannot supply
queries. The script writes JSON: per flow, a rule, a CWE and the ordered steps as file and line
only. Each flow becomes a candidate attributed to ``engine="joern"`` whose taint path runs from the
first step to the last, through the common SARIF code-flow conversion, so the aggregation layer can
treat agreement with the native taint engine as a confidence signal rather than a duplicate.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from codekavach.analysis.engines.adapters.cli_engine import CliAdapter
from codekavach.analysis.engines.base import (
    OUTPUT_TOKEN,
    ROOT_TOKEN,
    BuildTier,
    DistributionMode,
    EngineSpec,
)
from codekavach.analysis.engines.sarif.errors import SarifFormatError
from codekavach.config import Settings
from codekavach.core.models import Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "joern"
OUTPUT_FILE: Final = "joern.json"
SCRIPT: Final = Path(__file__).resolve().parents[1] / "data" / "joern" / "taint.sc"
MAX_STEPS: Final = 64

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="Joern",
    languages=frozenset(
        {
            Language.C,
            Language.CPP,
            Language.JAVA,
            Language.JAVASCRIPT,
            Language.PYTHON,
            Language.PHP,
            Language.GO,
            Language.KOTLIN,
            Language.CSHARP,
            Language.RUBY,
        }
    ),
    tier=BuildTier.NO_BUILD,
    output_format="json",
    spdx_licence="Apache-2.0",
    distribution=DistributionMode.CLIENT_INSTALLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=False,
    homepage="https://joern.io/",
    expect_exit_codes=frozenset({0}),
    weight=8,
    min_memory_mb=8192,
)


def _step(item: object) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    file, line = item.get("file"), item.get("line")
    if not isinstance(file, str) or not file or not isinstance(line, int) or line < 1:
        return None
    return {
        "location": {
            "physicalLocation": {
                "artifactLocation": {"uri": file},
                "region": {"startLine": line},
            }
        }
    }


def flows_to_sarif(raw: bytes) -> bytes:
    """The script's JSON flows as a SARIF log; the steps of a flow become one code flow."""
    try:
        flows = json.loads(raw) if raw.strip() else []
    except (ValueError, RecursionError):
        raise SarifFormatError(["the Joern output is not valid JSON"]) from None
    if not isinstance(flows, list):
        raise SarifFormatError(["the Joern output is not a list of flows"])
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for flow in flows:
        if not isinstance(flow, dict) or not isinstance(flow.get("steps"), list):
            continue
        steps = [step for step in map(_step, flow["steps"][:MAX_STEPS]) if step is not None]
        if not steps:
            continue
        rule_id = str(flow.get("rule") or "joern.flow")
        properties: dict[str, Any] = {"engine.analysis": "code-property-graph"}
        cwe = flow.get("cwe")
        if isinstance(cwe, int) and cwe > 0:
            properties["cwe"] = cwe
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": "error",
            "message": {"text": "Data from a source reaches a sink"},
            "locations": [steps[-1]["location"]],
            "properties": properties,
        }
        if len(steps) >= 2:
            result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
        rules.setdefault(rule_id, {"id": rule_id, "name": rule_id})
        results.append(result)
    log = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "joern", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(log).encode("utf-8")


class JoernAdapter(CliAdapter):
    """Adapter for Joern."""

    spec = SPEC
    executable = "joern"
    hint = "install Joern from https://github.com/joernio/joern/releases (needs a JDK)"
    output_file = OUTPUT_FILE

    def options(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> tuple[list[str], list[str]] | None:
        """CodeKavach's query script over the scan root, JSON to the output directory."""
        return (
            [
                "--script",
                str(SCRIPT),
                "--param",
                f"inputPath={ROOT_TOKEN}",
                "--param",
                f"outFile={OUTPUT_TOKEN}/{OUTPUT_FILE}",
            ],
            [],
        )

    def read_only_paths(self, settings: Settings) -> tuple[str, ...]:
        """The directory of the query script."""
        return (str(SCRIPT.parent),)

    def to_sarif(self, raw: bytes) -> bytes:
        """The flows as SARIF."""
        return flows_to_sarif(raw)
