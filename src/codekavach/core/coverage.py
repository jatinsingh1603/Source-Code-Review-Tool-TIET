"""What a scan did not look at, in sentences the CLI and the report share.

Owning epic: E31 (used by E05). A scan with few findings must not read like a clean bill of health
for code nobody analysed. ``coverage_notes`` states, from the scan summary, which files were left
out and which languages have no rules or no data-flow analysis, and, from the settings, which
analysers and stages the configuration switched off, whether the operator or the project did it.
The sentences hold counts, language names, engine ids and setting names only.
"""

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Final

from codekavach.config.models.root import Settings
from codekavach.core.models.enums import Language
from codekavach.core.models.summary import ScanSummary

UNREAD: Final[Mapping[str, str]] = MappingProxyType(
    {
        "too_large": "larger than the file size limit",
        "too_deep": "in directories below the depth limit",
        "unreadable": "not readable",
        "undecodable": "in an unknown text encoding",
        "binary_source": "with the name of a source file and binary content",
        "not_parsed": "not parsed (too large, too many syntax errors or out of time)",
        "partly_analysed": "on which an analysis failed or ran out of time",
        "rule_failed": "rules that failed or ran out of time on some file",
        "submodule": "Git submodules that are not checked out",
    }
)
"""Reasons that leave code out against the reader's expectation: also a warning of the CLI."""
NARROWED: Final[Mapping[str, str]] = MappingProxyType(
    {
        "outside_diff": "not changed since the base of the comparison",
        "outside_subproject": "outside the chosen sub-projects",
        "excluded": "excluded by scan.include, scan.exclude or as CodeKavach output",
        "ignored": "matched by an ignore file or by ingest.excludes",
        "symlink": "symbolic links",
        "binary": "binary",
    }
)
_NATIVE: Final = (
    ("rules", "pattern rules"),
    ("authz", "access-control analysis"),
    ("secrets", "secret detection"),
    ("sca", "dependency analysis"),
    ("iac", "infrastructure-as-code checks"),
)


def _listed(counts: Sequence[tuple[str, int]], words: Mapping[str, str]) -> str:
    return "; ".join(f"{count} {words[reason]}" for reason, count in counts if reason in words)


def _languages(counts: Sequence[tuple[str, int]]) -> str:
    return ", ".join(f"{_display(name)} ({count})" for name, count in counts)


def _display(name: str) -> str:
    try:
        return Language(name).display_name
    except ValueError:
        return name


def without_rules_notes(summary: ScanSummary) -> tuple[str, ...]:
    """The languages of the project that no code analysis covers, in one sentence, if any."""
    said = without_rules_sentence(summary.files_without_rules)
    return (said,) if said else ()


def without_rules_sentence(counts: Sequence[tuple[str, int]]) -> str:
    """The sentence about files, counted by language, that no code analysis covers."""
    if not counts:
        return ""
    return (
        "CodeKavach has no rules and no data-flow analysis for these files, so the absence of "
        f"findings in them means nothing: {_languages(counts)}."
    )


def warning_notes(summary: ScanSummary | None, settings: Settings | None) -> tuple[str, ...]:
    """The gaps a reader of the terminal output must know: code that was not analysed."""
    notes: list[str] = []
    if summary is not None:
        unread = _listed(summary.files_left_out, UNREAD)
        if unread:
            notes.append(f"Some of the code was not analysed: {unread}.")
        notes.extend(without_rules_notes(summary))
        if summary.files_without_taint:
            notes.append(
                "Data-flow (taint) analysis does not cover these files; their findings come from "
                f"pattern rules only: {_languages(summary.files_without_taint)}."
            )
        notes.extend(_exploit_limits(summary))
    return (*notes, *_switched_off(settings))


_FAILED: Final = {
    "parse": "parsing the code, which rules and data-flow analysis need",
    "analyse-rules": "the pattern rules",
    "analyse-taint": "the data-flow (taint) analysis",
    "analyse-secrets": "secret detection",
    "analyse-sca": "the dependency analysis",
    "analyse-iac": "the infrastructure-as-code checks",
    "analyse-engines": "all external engines",
    "privacy-prepare": "preparing code for the model, so no finding was reviewed by one",
    "llm-review": "the review by the model",
    "restore": "reading the answers of the model back",
    "verify": "checking the evidence of the findings",
}


def _failed_analyses(summary: ScanSummary) -> list[str]:
    """What broke during the run. The terminal and the scan log name it by stage as well."""
    if not summary.analyses_failed:
        return []
    names = []
    for name in summary.analyses_failed:
        _, _, engine = name.partition(":")
        names.append(f"the engine {engine}" if engine else _FAILED.get(name, f"the stage {name}"))
    return [
        "Parts of this scan failed and are missing from the results, so the absence of findings "
        f"of their kind means nothing: {'; '.join(names)}."
    ]


def _exploit_limits(summary: ScanSummary) -> list[str]:
    """What is wrong with the exploit snapshot the operator configured, if anything."""
    if summary.exploit_snapshot == "unreadable":
        return [
            "The exploit snapshot of risk.exploit.snapshot_dir could not be read, so its KEV, "
            "EPSS and LEV data is missing from the dependency findings."
        ]
    if summary.exploit_snapshot == "stale" and summary.exploit_snapshot_date is not None:
        return [
            f"The exploit snapshot dates from {summary.exploit_snapshot_date.isoformat()} and is "
            "older than risk.exploit.max_snapshot_age_days allows. A dependency may have come "
            "under attack since then."
        ]
    return []


def coverage_notes(summary: ScanSummary | None, settings: Settings | None) -> tuple[str, ...]:
    """Everything the limitations section of the report says about what was not looked at."""
    notes = list(warning_notes(summary, settings))
    if summary is not None:
        notes[:0] = _failed_analyses(summary)
        narrowed = _listed(summary.files_left_out, NARROWED)
        if narrowed:
            notes.append(f"Files and directories left out of the scan by choice: {narrowed}.")
        notes.extend(_taint_limits(summary))
        notes.extend(_discovery_limits(summary))
        if summary.routers_planned:
            notes.append(
                "The model was asked about the unclear routes of "
                f"{summary.routers_planned} router(s), in stand-ins, and "
                f"{summary.routers_reviewed} were answered."
            )
    return tuple(notes)


def _discovery_limits(summary: ScanSummary) -> list[str]:
    """How far the model looked where no rule fired, when that was asked for."""
    if summary.discovery_planned is None:
        return []
    if summary.discovery_planned == 0:
        return [
            "Discovery was on, but no function was chosen for it: none that an entry point "
            "reaches was left without a finding and free to be sent."
        ]
    asked, answered = summary.discovery_planned, summary.discovery_reviewed
    return [
        f"Discovery asked the model about {asked} function{'' if asked == 1 else 's'} no rule had "
        f"flagged, and {answered} {'was' if answered == 1 else 'were'} answered. The rest of the "
        "code was examined by rules and data-flow analysis only."
    ]


def _switched_off(settings: Settings | None) -> list[str]:
    """The analysers and stages the settings of the run left out."""
    if settings is None:
        return []
    engines, notes = settings.engines, []
    if not engines.native.taint:
        notes.append("Data-flow (taint) analysis was switched off for this run.")
    off = [words for name, words in _NATIVE if not getattr(engines.native, name)]
    if not settings.sca.enabled and engines.native.sca:
        off.append("dependency analysis")
    if off:
        notes.append(f"Switched off for this run: {', '.join(off)}.")
    forced = {name: options.enabled for name, options in engines.options.items()}
    disabled = {name for name in engines.disabled if forced.get(name) is not True}
    disabled |= {name for name, enabled in forced.items() if enabled is False}
    if disabled:
        notes.append(
            "The configuration switched off these external engines: "
            f"{', '.join(sorted(disabled))}. What they would have found is not in the results."
        )
    if engines.enabled:
        chosen = sorted(
            ({*engines.enabled} | {name for name, on in forced.items() if on}) - disabled
        )
        notes.append(
            "The configuration limited the external engines to: "
            f"{', '.join(chosen) or 'none of them'}."
        )
    if settings.scan.skip_stages:
        notes.append(
            f"The configuration skipped these stages: {', '.join(settings.scan.skip_stages)}."
        )
    return notes


def _taint_limits(summary: ScanSummary) -> list[str]:
    """Where the settings or the size of the project cut data-flow analysis short."""
    notes = []
    if summary.taint_calls_blocked is not None:
        notes.append(
            "Data-flow analysis ran with taint.unknown_callee = block: the result of a call to a "
            "function it has no model of was treated as clean. This applied to "
            f"{summary.taint_calls_blocked} call(s) that could carry untrusted data, and a flow "
            "through one of them is not reported."
        )
    if summary.taint_functions_unsummarised:
        notes.append(
            f"Data flow across function calls left out {summary.taint_functions_unsummarised} "
            "function(s), because the scan reached the limit taint.max_summarised_functions or "
            "their analysis failed. A call to one of them was treated as a call to unknown code."
        )
    if summary.taint_functions_skipped:
        notes.append(
            f"Data-flow analysis did not look into {summary.taint_functions_skipped} function(s) "
            "that are larger than taint.max_function_nodes or taint.max_blocks or took longer than "
            "taint.timeout_seconds. A flow that starts or ends inside one of them is not reported."
        )
    return notes
