"""Generate the Python API reference pages of the documentation site (E41-01).

Usage::

    python tools/docs/gen_api_pages.py [OUT_DIR]

The build hook (``tools/docs/hooks.py``) calls :func:`generate` on every ``mkdocs build``; the
pages exist only in the build and therefore cannot drift. Each page is a short prose introduction
and a curated member list rendered from docstrings by mkdocstrings.

The module list is explicit on purpose: an automatic sweep would publish internals and break on
every new module. Publishing a module is one entry in ``MODULES`` (plus its navigation line in
``mkdocs.yml``, which ``tools/docs/check_nav.py`` asks for). :func:`generate` imports every listed
module, so the documentation build doubles as an import-time check, and it fails for a module
that cannot be imported or has no docstring.
"""

import argparse
import importlib
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

API_DIR: Final = "reference/api"


class ApiPageError(Exception):
    """A listed module cannot be documented: no import, no docstring, or a missing member."""


@dataclass(frozen=True)
class ApiModule:
    """One page of the API reference."""

    name: str
    title: str
    intro: str
    members: tuple[str, ...] = ()

    @property
    def page(self) -> str:
        """Docs-relative path of the generated page."""
        return f"{API_DIR}/{self.name}.md"


MODULES: Final = (
    ApiModule(
        "codekavach.core.models",
        "Domain models",
        "The records every stage reads and writes: what was found, where, why it is believed, "
        "what was sent to a model and what came back. Import them from `codekavach.core.models`, "
        "never from the submodules. The field-by-field reference is the "
        "[domain model page](../domain-model.md).",
        (
            "Finding",
            "Location",
            "CodeRegion",
            "Evidence",
            "TaintPath",
            "Candidate",
            "CodeSlice",
            "SanitisedPayload",
            "LLMVerdict",
            "EgressRecord",
            "Scan",
            "Project",
            "Severity",
            "PrivacyLevel",
            "TrustTier",
            "compute_fingerprint",
            "require_sanitised",
        ),
    ),
    ApiModule(
        "codekavach.core.pipeline.stage",
        "Stage protocol",
        "The contract a pipeline stage implements and the metadata the orchestrator reads from "
        "it. How to write one is in [Writing a stage](../writing-a-stage.md).",
        ("Stage", "StageCategory", "FailurePolicy", "StageInfo", "describe_stage"),
    ),
    ApiModule(
        "codekavach.core.pipeline.context",
        "Run context",
        "What one run gives every stage: the scan root, settings, artefact store, consent and "
        "cancellation.",
        ("RunContext", "ScanRoot", "ConsentDecision"),
    ),
    ApiModule(
        "codekavach.core.pipeline.orchestrator",
        "Orchestrator",
        "Runs the stages of a plan in dependency waves under their failure policies. The "
        "stage order and artefact keys are in the [pipeline reference](../pipeline.md).",
        ("Orchestrator",),
    ),
    ApiModule(
        "codekavach.config",
        "Configuration",
        "Loading, validating and masking the layered settings. Every key is listed in the "
        "[configuration key reference](../../configuration/reference.md).",
        (
            "load_settings",
            "LoadedConfig",
            "Settings",
            "SecretRef",
            "parse_secret_ref",
            "mask_settings",
            "ConfigError",
            "ConfigErrorCode",
            "ConfigIssue",
            "Layer",
            "Origin",
        ),
    ),
    ApiModule(
        "codekavach.privacy.levels",
        "Privacy levels",
        "What each privacy level sends and which trust tiers may review at it. The levels are "
        "explained in [Privacy levels](../privacy-levels.md).",
        ("LevelPlan", "plan_for", "level_available", "llm_review_allowed", "needs_reconsent"),
    ),
    ApiModule(
        "codekavach.privacy.attestation",
        "Privacy attestation",
        "The statement of what a scan sent, at which level, under which policy, and whether the "
        "zero-leak check passed.",
        ("Attestation", "ZeroLeakResult", "build_attestation"),
    ),
    ApiModule(
        "codekavach.privacy.egress.guard",
        "Egress guard",
        "The last check before anything leaves: host allow-list, leak scanners and the "
        "single-use ticket the transport requires (invariants I1 and I4).",
        ("EgressGuard", "ScannerRegistry", "LeakScanner", "host_allowed"),
    ),
    ApiModule(
        "codekavach.privacy.egress.ledger",
        "Egress ledger",
        "The hash-chained record of every request sent, which an auditor verifies.",
        ("EgressDraft", "ChainReport", "LedgerError", "LedgerIntegrityError"),
    ),
)


def check_module(module: ApiModule) -> None:
    """Raise :class:`ApiPageError` unless ``module`` imports, has a docstring and its members."""
    try:
        imported = importlib.import_module(module.name)
    except Exception as error:
        raise ApiPageError(f"{module.name}: cannot be imported: {error!r}") from error
    if not (imported.__doc__ or "").strip():
        raise ApiPageError(f"{module.name}: has no module docstring")
    missing = [member for member in module.members if not hasattr(imported, member)]
    if missing:
        raise ApiPageError(f"{module.name}: does not define {', '.join(missing)}")


def render(module: ApiModule) -> str:
    """The Markdown of one API page: title, introduction and the mkdocstrings directive."""
    lines = [
        f"# {module.title}",
        "",
        f"`{module.name}`",
        "",
        module.intro,
        "",
        "Generated from the docstrings at build time by `tools/docs/gen_api_pages.py`.",
        "",
        f"::: {module.name}",
        "    options:",
        "      show_root_heading: false",
    ]
    if module.members:
        lines.append("      members:")
        lines.extend(f"        - {member}" for member in module.members)
    return "\n".join(lines) + "\n"


def render_index(modules: Sequence[ApiModule]) -> str:
    """The index page of the API reference."""
    lines = [
        "# Python API",
        "",
        "The public Python surfaces of CodeKavach, rendered from their docstrings on every build. "
        "Only the modules listed here are published; everything else is internal and may change "
        "without notice. Docstrings use the Google style (`CONTRIBUTING.md`).",
        "",
        "| Module | Page |",
        "|--------|------|",
    ]
    lines.extend(f"| `{m.name}` | [{m.title}]({m.name}.md) |" for m in modules)
    return "\n".join(lines) + "\n"


def generate(modules: Sequence[ApiModule], out_dir: Path) -> list[Path]:
    """Write one page per module and the index under ``out_dir``; return the paths.

    Every module must import cleanly, carry a module docstring and define the members it lists;
    otherwise :class:`ApiPageError` is raised and nothing is written.
    """
    for module in modules:
        check_module(module)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for module in modules:
        path = out_dir / f"{module.name}.md"
        path.write_text(render(module), encoding="utf-8")
        written.append(path)
    index = out_dir / "index.md"
    index.write_text(render_index(modules), encoding="utf-8")
    written.append(index)
    return written


def main(argv: Sequence[str] | None = None) -> int:
    """Write the pages into a directory, for inspection."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out_dir", nargs="?", type=Path, default=Path("build/api-pages"))
    args = parser.parse_args(argv)
    try:
        paths = generate(MODULES, args.out_dir)
    except ApiPageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for path in paths:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
