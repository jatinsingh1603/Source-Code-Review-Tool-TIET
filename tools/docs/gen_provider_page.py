"""Generate ``docs/reference/providers.md`` from the adapter registry (E22-04).

Owning epic: E22.

Run ``uv run python tools/docs/gen_provider_page.py`` after changing an adapter, a capability, a
metadata row, a preset or a conformance recording; ``tests/unit/llm/test_providers_doc.py`` fails
while the committed file differs from what this module renders, so a kind can never be missing from
the page.

What is said about verification comes from the recordings under ``tests/conformance/cassettes`` and
from nothing else: a kind without one is "request shape tested only".
"""

import json
import sys
from pathlib import Path
from typing import Any, Final

from codekavach.config.models.llm import (
    BUILTIN_PROVIDERS,
    OLLAMA,
    OLLAMA_MODEL_VARIABLE,
    PRESETS,
    VENDOR_BASE_URLS,
    ProviderKind,
    ProviderSettings,
)
from codekavach.config.provider_terms import shipped_terms
from codekavach.llm.providers.registry import REGISTRY, load_provider_metadata

OUTPUT: Final = Path("docs") / "reference" / "providers.md"
CASSETTES: Final = Path("tests") / "conformance" / "cassettes"
SHAPE_ONLY: Final = "request shape tested only"
_IN_PROCESS: Final = frozenset({ProviderKind.MOCK.value, ProviderKind.REPLAY.value})


def recordings(directory: Path) -> dict[str, list[dict[str, Any]]]:
    """What each committed cassette says of its recording, by provider kind.

    Raises:
        FileNotFoundError: there is no such directory, so nothing can be said about any kind.
    """
    if not directory.is_dir():
        raise FileNotFoundError(
            f"no conformance recordings at {directory}; run this in the repository"
        )
    found: dict[str, list[dict[str, Any]]] = {}
    for path in sorted(directory.glob("*/*.json")):
        about = json.loads(path.read_text(encoding="utf-8"))["conformance"]
        found.setdefault(str(about["kind"]), []).append(about)
    return found


def _verification(kind: str, recorded: list[dict[str, Any]]) -> str:
    """How far ``kind`` was checked against something that answered, in words."""
    if kind in _IN_PROCESS:
        return "answers in this process"
    if not recorded:
        return SHAPE_ONLY
    vendor = VENDOR_BASE_URLS.get(ProviderKind(kind), "")
    said = []
    for about in sorted(recorded, key=lambda item: (item["recorded_at"], item["model"])):
        text = (
            f"answer recorded from `{about['host']}` on {about['recorded_at']} "
            f"(`{about['model']}`, {about['wire_format']})"
        )
        if vendor and f"//{about['host']}/" not in f"{vendor}/":
            text += ", not from the vendor's own endpoint"
        said.append(text)
    return "; ".join(said)


def _tier(kind: str) -> str:
    """The trust tier of ``kind`` unless ``trust_tier`` or a loopback address says otherwise."""
    return ProviderSettings(kind=ProviderKind(kind)).effective_trust_tier.value


def _enabled_by(provider_id: str) -> str:
    """The variables that add the built-in ``provider_id``."""
    variable = BUILTIN_PROVIDERS[provider_id]
    if provider_id == OLLAMA:
        return f"its address in `{variable}` and a model in `{OLLAMA_MODEL_VARIABLE}`"
    return f"its key in `{variable}`, or in the file named by `{variable}_FILE`"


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


def render(cassettes: Path = CASSETTES) -> str:
    """The Markdown page, with the verification read from ``cassettes``."""
    recorded = recordings(cassettes)
    lines = [
        "# LLM providers",
        "",
        "<!-- Written by `uv run python tools/docs/gen_provider_page.py`; do not edit. -->",
        "",
        "Every provider kind CodeKavach knows, the wire format its adapter speaks, and how far it "
        "has been verified. Adapters build requests and parse answers only; every request leaves "
        "through the egress guard, the ledger and the single transport (invariant I1).",
        "",
        'The last column says what has really answered. "Request shape tested only" means that the '
        "requests and hand-written answers of that wire format are tested offline, and that no "
        "real endpoint of this kind has been recorded. [Provider conformance]"
        "(../process/provider-conformance.md) says how a recording is made and how support may be "
        "described. The trust tier is that of a provider without a `trust_tier` of its own; an "
        "`openai-compatible` server at a loopback address is `local`.",
        "",
        "| kind | name | wire format | trust tier | key | structured output | verification |",
        "|------|------|-------------|------------|-----|-------------------|--------------|",
    ]
    for kind, row in sorted(load_provider_metadata().items()):
        spec = REGISTRY.get(kind)
        modes = ", ".join(spec.capabilities.structured_modes) if spec is not None else "-"
        lines.append(
            f"| `{kind}` | {row.display_name} | {row.wire_format} | {_tier(kind)} | "
            f"{_flag(row.needs_key)} | {modes} | "
            f"{_verification(kind, recorded.get(kind, []))} |"
        )
    lines += _terms_lines()
    lines += [
        "",
        "## Presets",
        "",
        'A provider entry with `preset = "<name>"` takes the preset\'s endpoint, model, key '
        "reference and options; anything set explicitly in the entry wins.",
        "",
        "| preset | kind | endpoint | trust tier | default model | key reference |",
        "|--------|------|----------|------------|---------------|---------------|",
    ]
    for name, preset in sorted(PRESETS.items()):
        lines.append(
            f"| `{name}` | `{preset.kind.value}` | {preset.base_url or '-'} | "
            f"{ProviderSettings.model_validate({'preset': name}).effective_trust_tier.value} | "
            f"{preset.model or '-'} | {preset.api_key or 'kind default'} |"
        )
    lines += [
        "",
        "## Built-in providers",
        "",
        "Any preset can be named with `--provider <id>` or as `llm.default_provider`, with "
        "`--model` when it has no default model. The built-in ones are also present, without "
        "being named, when these variables are set. `auto` never selects a preset that is not "
        "configured.",
        "",
    ]
    for provider_id in sorted(BUILTIN_PROVIDERS):
        lines.append(f"- `{provider_id}`: {_enabled_by(provider_id)}")
    lines += [
        "",
        "## Conformance",
        "",
        "`pytest tests/conformance -m conformance` checks every adapter kind offline and replays "
        "the responses recorded under `tests/conformance/cassettes/` by "
        "`tools/record_conformance.py` (bundled synthetic payload only). "
        "`CODEKAVACH_CONFORMANCE_LIVE=1` adds a live probe of the providers named in "
        "`CODEKAVACH_CONFORMANCE_PROVIDERS` (default `agentrouter`); it is skipped without a key, "
        "and refused for a provider whose retention terms nobody has read.",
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
