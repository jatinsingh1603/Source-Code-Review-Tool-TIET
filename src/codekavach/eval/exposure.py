"""How much of a project one scan discloses: the volume metric M7 (#281).

Owning epic: E37.

Nothing here counts a file, a function or a line again. The shares come from the rows the scan
itself recorded for its privacy attestation, whose denominators are the ingestion inventory (without
vendored, generated and minified files) and whose numerators are unions, so a line that is sent
twice counts once. The figures of an evaluation and of the attestation of the same scan are equal
for that reason. Totals over every scan of the project come from the exposure account in the same
way.

Token counts are those of the requests in the ledger that were sent. A payload that the egress guard
stopped is counted by its block code and in no token figure.

At L4 a payload holds abstract facts and is cut from no line, so its shares are zero: that is
measured, not missing. Without the rows (a scan that ended before it prepared anything) the shares
are ``None``.
"""

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.eval.corpus import PayloadView
from codekavach.privacy.egress.aggregation import ACCOUNT_FILE, Denominators, ExposureAccount

UNITS: Final = ("files", "functions", "lines")
_ROW: Final[Mapping[str, str]] = {
    "files": "exposure_files",
    "functions": "exposure_symbols",
    "lines": "exposure_lines",
}


@dataclass(frozen=True)
class Disclosed:
    """What a scan recorded about its disclosure: counts only, no path and no name."""

    counts: Mapping[str, tuple[int, int]] = field(default_factory=dict)
    """``(disclosed, in the inventory)`` for each of ``UNITS``."""
    engagement: Mapping[str, tuple[int, int]] = field(default_factory=dict)
    """The same over every scan of the project that the exposure account has kept."""
    expansions: int = 0
    context_rounds: int = 0

    @classmethod
    def from_store(cls, layout: StateLayout, scan_id: str, provider: str | None) -> "Disclosed":
        """What the stored scan recorded; empty when it prepared nothing."""
        store = OnDiskArtefactStore.open_existing(layout, scan_id)
        key = next((k for k in (keys.DISCLOSED, keys.DISCLOSURE) if store.has(k)), None)
        if key is None:
            return cls()
        rows = store.get(key, DisclosureRows)
        counts = {unit: _pair(rows.get(row, "")) for unit, row in _ROW.items()}
        return cls(
            counts={unit: pair for unit, pair in counts.items() if pair is not None},
            engagement=_engagement(layout, provider, counts),
            expansions=int(rows.get("context_expansions")),
            context_rounds=int(rows.get("context_rounds")),
        )


def _pair(text: str) -> tuple[int, int] | None:
    shown, _, whole = text.partition("/")
    return (int(shown), int(whole)) if whole else None


def _engagement(
    layout: StateLayout, provider: str | None, counts: Mapping[str, tuple[int, int] | None]
) -> dict[str, tuple[int, int]]:
    """The union over the scans in the exposure account; empty when it cannot be read."""
    path = layout.root / ACCOUNT_FILE
    whole = {unit: pair[1] for unit, pair in counts.items() if pair is not None}
    if provider is None or len(whole) < len(UNITS) or not path.is_file():
        return {}
    account = ExposureAccount(
        whole["lines"],
        path=path,
        denominators=Denominators(
            files=whole["files"], symbols=whole["functions"], lines=whole["lines"]
        ),
    )
    if account.exhausted:
        return {}
    total = account.snapshot(provider, scope="engagement")
    shown = {"files": total.files, "functions": total.symbols, "lines": total.lines}
    return {unit: (shown[unit], whole[unit]) for unit in UNITS}


def share(shown: int, whole: int) -> float:
    """``shown`` of ``whole`` in 0 to 1. Nothing of an empty project is a share of zero."""
    return round(min(shown / whole, 1.0), 4) if whole > 0 else 0.0


def _shares(counts: Mapping[str, tuple[int, int]]) -> dict[str, Any] | None:
    if not counts:
        return None
    return {
        unit: {"disclosed": shown, "of": whole, "share": share(shown, whole)}
        for unit, (shown, whole) in counts.items()
    }


def exposure(payloads: Sequence[PayloadView], disclosed: Disclosed) -> dict[str, Any]:
    """The disclosure volume of ``payloads``, one view per request, and of the scan they are of."""
    sent = [payload for payload in payloads if payload.sent]
    blocked = Counter(payload.outcome.partition(":")[2] for payload in payloads if payload.blocked)
    tokens = sum(payload.prompt_tokens for payload in sent)
    findings = len({payload.candidate_id for payload in sent if payload.candidate_id})
    return {
        "shares": _shares(disclosed.counts),
        "engagement": _shares(disclosed.engagement),
        "payloads": len(payloads),
        "payloads_sent": len(sent),
        "findings_reviewed": findings,
        "tokens_sent": tokens,
        "tokens_per_finding": round(tokens / findings, 1) if findings else None,
        "context_rounds": disclosed.context_rounds,
        "context_expansions": disclosed.expansions,
        "blocked_share": share(sum(blocked.values()), len(payloads)),
        "blocked_by_code": {
            code: {"count": count, "share": share(count, len(payloads))}
            for code, count in sorted(blocked.items())
        },
    }


def exposure_lines(levels: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The Markdown table of the ``exposure`` blocks of ``levels``."""
    rows = {level: e["exposure"] for level, e in levels.items() if e.get("exposure")}
    if not rows:
        return []

    def cell(block: Mapping[str, Any] | None, unit: str) -> str:
        if block is None:
            return "not measured"
        figure = block[unit]
        return f"{figure['disclosed']} of {figure['of']} ({100 * figure['share']:.1f}%)"

    def blocks(row: Mapping[str, Any]) -> str:
        codes = row["blocked_by_code"].items()
        return ", ".join(f"{code} {100 * item['share']:.1f}%" for code, item in codes) or "none"

    lines = [
        "",
        "## Volume disclosed",
        "",
        "Of the project as scanned, without vendored, generated and minified files. A line that is "
        "sent more than once counts once. These are the figures of the privacy attestation.",
        "",
        "| Level | Files | Functions | Lines | Lines over all scans | Requests | Tokens sent | "
        "Tokens per finding | Context expansions | Blocked |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    lines += [
        f"| {level} | {cell(row['shares'], 'files')} | {cell(row['shares'], 'functions')} | "
        f"{cell(row['shares'], 'lines')} | {cell(row['engagement'], 'lines')} | "
        f"{row['payloads_sent']} | {row['tokens_sent']} | "
        f"{'-' if row['tokens_per_finding'] is None else row['tokens_per_finding']} | "
        f"{row['context_expansions']} | {blocks(row)} |"
        for level, row in rows.items()
    ]
    return lines
