"""Generate ``docs/reference/providers.md`` from the adapter registry (E22-04).

Owning epic: E22.

Run ``uv run python -m codekavach.llm.providers.docgen`` after changing an adapter, a capability, a
metadata row or a preset; ``tests/unit/llm/test_providers_doc.py`` fails while the committed file
differs from what this module renders, so a kind can never be missing from the page.
"""

import sys
from pathlib import Path
from typing import Final

from codekavach.config.models.llm import BUILTIN_PROVIDERS, PRESETS
from codekavach.config.provider_terms import shipped_terms
from codekavach.llm.providers.registry import REGISTRY, load_provider_metadata

OUTPUT: Final = Path("docs") / "reference" / "providers.md"
_VERIFICATION: Final = {
    "live": "verified against a live endpoint",
    "offline": "verified offline (request building and recorded envelopes)",
    "unavailable": "no adapter in this build",
}


def _flag(value: bool) -> str:
    return "yes" if value else "no"


def _terms_lines() -> list[str]:
    """The shipped record of what each hosted provider keeps, from ``data/llm/providers.yaml``."""
    shipped = shipped_terms()
    rows = {
        **{f"kind `{name}`": terms for name, terms in shipped.kinds.items()},
        **{
            f"preset `{name}`": terms
            for name, terms in shipped.presets.items()
            if name not in shipped.kinds
        },
    }
    lines = [
        "",
        "## Retention, training and processors",
        "",
        "What each provider's own page said on the day it was read. It is not a contract: check "
        'yours. "unknown" means that nobody has read a page, so the terms are not verified. An '
        "intermediary passes payloads on to the vendor of the model and is an additional data "
        "processor. `llm.provider_terms_file` replaces entries with your own.",
        "",
        "| provider | operator | intermediary | days kept | trains | zero retention | read |",
        "|----------|----------|--------------|-----------|--------|----------------|------|",
    ]
    notes = []
    for name, terms in sorted(rows.items()):
        if terms.hosting not in {"vendor", "aggregator"}:
            continue
        read = f"[{terms.checked}]({terms.docs_url})" if terms.checked else "not read"
        lines.append(
            f"| {name} | {terms.operator} | {_flag(terms.aggregator)} | {terms.retention_days} | "
            f"{terms.training} | {terms.zero_retention} | {read} |"
        )
        notes += [f"- {name}: zero retention leaves out {x}." for x in
                  terms.zero_retention_exclusions]  # fmt: skip
        if terms.note:
            notes.append(f"- {name}: {terms.note}")
    return [*lines, "", *notes]


def render() -> str:
    """The Markdown page."""
    lines = [
        "# LLM providers",
        "",
        "<!-- Written by `uv run python -m codekavach.llm.providers.docgen`; do not edit. -->",
        "",
        "Every provider kind CodeKavach knows, the wire format its adapter speaks, and how far it "
        "has been verified. Adapters build requests and parse answers only; every request leaves "
        "through the egress guard, the ledger and the single transport (invariant I1).",
        "",
        "| kind | name | wire format | local | key | structured output | verification |",
        "|------|------|-------------|-------|-----|-------------------|--------------|",
    ]
    for kind, row in sorted(load_provider_metadata().items()):
        spec = REGISTRY.get(kind)
        modes = ", ".join(spec.capabilities.structured_modes) if spec is not None else "-"
        lines.append(
            f"| `{kind}` | {row.display_name} | {row.wire_format} | {_flag(row.local)} | "
            f"{_flag(row.needs_key)} | {modes} | {_VERIFICATION[row.verification]} |"
        )
    lines += _terms_lines()
    lines += [
        "",
        "## Presets",
        "",
        'A provider entry with `preset = "<name>"` takes the preset\'s endpoint, model, key '
        "reference and options; anything set explicitly in the entry wins.",
        "",
        "| preset | kind | endpoint | default model | key reference |",
        "|--------|------|----------|---------------|---------------|",
    ]
    for name, preset in sorted(PRESETS.items()):
        lines.append(
            f"| `{name}` | `{preset.kind.value}` | {preset.base_url or '-'} | "
            f"{preset.model or '-'} | {preset.api_key or 'kind default'} |"
        )
    lines += [
        "",
        "## Built-in providers",
        "",
        "These are present without configuration when named with `--provider <id>` (or as "
        "`llm.default_provider`) or when their key variable is set. `auto` never selects them.",
        "",
    ]
    for provider_id, variable in sorted(BUILTIN_PROVIDERS.items()):
        lines.append(
            f"- `{provider_id}`: key in `{variable}`, or in the file named by `{variable}_FILE`"
        )
    lines += [
        "",
        "## Conformance",
        "",
        "`pytest tests/conformance -m conformance` checks every adapter kind offline and replays "
        "the responses recorded under `tests/conformance/cassettes/` by "
        "`tools/record_conformance.py` (bundled synthetic payload only). "
        "`CODEKAVACH_CONFORMANCE_LIVE=1` adds a live probe of the providers named in "
        "`CODEKAVACH_CONFORMANCE_PROVIDERS` (default `agentrouter`); it is skipped without a key.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    """Write the page (the test compares it; this module only writes)."""
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(render(), encoding="utf-8")
    sys.stdout.write(f"{OUTPUT}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
