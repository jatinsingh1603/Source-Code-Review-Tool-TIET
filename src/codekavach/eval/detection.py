"""Detection experiment runner (#279).

Arms:

``engines-only``
    deterministic analysis, the LLM switched off (the baseline every other arm is compared with);
``L1`` .. ``L4``
    the full pipeline with the LLM review at that privacy level, on the chosen provider;
``l4_vs_l3`` (E27-02)
    an ablation, not an arm: the same candidates reviewed at L3 and at L4 on one local provider,
    reporting agreement, flips each way, L4 abstentions and how much text each level sent
    (``compare_levels``);
``llm-raw``
    *not run*: sending raw code to a model is allowed only on synthetic fixtures and bypasses the
    privacy layer by definition, which this harness does not do. It is listed as skipped so a
    results file says so instead of silently omitting the arm.

A finding the LLM reviewed and judged not vulnerable is dropped from the reported set of an LLM
arm, the way the report treats it.
"""

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from codekavach.eval.controls import RunControls
from codekavach.eval.datasets.layouts import Dataset, resolve_dataset
from codekavach.eval.export import write_detection_outputs
from codekavach.eval.matcher import match
from codekavach.eval.metrics import breakdowns, score_result, to_reported
from codekavach.eval.provenance import command_line, provenance
from codekavach.eval.scanrun import (
    ScanArtifacts,
    authorise,
    levels_for,
    scan_dataset,
)

ENGINES_ONLY = "engines-only"
LLM_RAW = "llm-raw"
ENGINES_LEVEL = "L0"  # nothing is sent; the strictest level satisfies every policy floor
SCHEMA_VERSION = 3
BOOTSTRAP_SEED = 20260101


@dataclass
class ArmResult:
    """Metrics of one arm."""

    arm: str
    level: str | None
    provider: str
    findings: int
    in_scope_findings: int
    out_of_scope: int
    duplicates: int
    on_controls: int
    overall: dict[str, Any]
    by_cwe: dict[str, Any] = field(default_factory=dict)
    by_family: dict[str, Any] = field(default_factory=dict)
    by_language: dict[str, Any] = field(default_factory=dict)
    missed: list[str] = field(default_factory=list)
    duration_s: float = 0.0
    skipped_reason: str | None = None
    prepared: int = 0
    reviewed: int = 0
    note: str | None = None


def _review_note(artifacts: ScanArtifacts, reviewed: int) -> str | None:
    """What the figures of an arm hide when the model did not answer for every payload."""
    if not artifacts.llm_enabled or reviewed >= artifacts.prepared:
        return None
    if not reviewed:
        return (
            f"the provider answered none of the {artifacts.prepared} requests: these are the "
            "figures of the engines alone, not of a review"
        )
    return f"the provider answered for {reviewed} of {artifacts.prepared} candidates only"


def _kept(artifacts: ScanArtifacts) -> list[Any]:
    # The mock provider answers with canned verdicts that carry no judgement, so its verdicts
    # are not allowed to remove findings: a mock arm measures the pipeline, not a model.
    if artifacts.provider == "mock":
        return list(artifacts.findings)
    kept = []
    for finding in artifacts.findings:
        reviews = finding.provenance.llm_reviews
        if reviews and all(r.is_vulnerable is False for r in reviews):
            continue
        kept.append(finding)
    return kept


def evaluate_arm(
    dataset: Dataset, artifacts: ScanArtifacts, *, arm: str, window: int = 3
) -> ArmResult:
    """Match one scan's findings against the dataset's labels and score them."""
    reported = [
        replace(item, file=artifacts.original_path(item.file))
        for item in to_reported(_kept(artifacts))
    ]
    result = match(dataset.truth, reported, window=window, unscored=dataset.unscored)
    groups = breakdowns(result)
    reviewed = sum(1 for f in artifacts.findings if f.provenance.llm_reviews)
    return ArmResult(
        arm=arm,
        level=None if arm == ENGINES_ONLY else artifacts.level,
        provider=artifacts.provider if artifacts.llm_enabled else "none",
        findings=len(reported),
        in_scope_findings=len(result.matched) + len(result.false_positives) + result.duplicates,
        out_of_scope=result.out_of_scope,
        duplicates=result.duplicates,
        on_controls=len(result.on_controls),
        overall=score_result(result).to_dict(),
        by_cwe={k: v.to_dict() for k, v in groups["by_cwe"].items()},
        by_family={k: v.to_dict() for k, v in groups["by_family"].items()},
        by_language={k: v.to_dict() for k, v in groups["by_language"].items()},
        missed=[t.id for t in result.missed],
        duration_s=round(artifacts.duration_s, 2),
        prepared=artifacts.prepared,
        reviewed=reviewed,
        note=_review_note(artifacts, reviewed),
    )


L4_VS_L3 = "l4_vs_l3"
_COMPARE_PROVIDERS = frozenset({"mock", "replay"})


def verdicts(artifacts: ScanArtifacts) -> dict[str, tuple[bool | None, bool]]:
    """Fingerprint to (verdict, abstained) of each finding's first review."""
    out: dict[str, tuple[bool | None, bool]] = {}
    for finding in artifacts.findings:
        reviews = finding.provenance.llm_reviews
        if reviews:
            out[finding.fingerprint] = (reviews[0].is_vulnerable, reviews[0].abstained)
    return out


def _sent(artifacts: ScanArtifacts) -> dict[str, int]:
    sent = [p for p in artifacts.payloads if p.sent]
    return {"payloads": len(sent), "characters": sum(len(p.text) for p in sent)}


def compare_levels(
    dataset: Dataset,
    *,
    provider: str = "mock",
    baseline: str = "L3",
    candidate: str = "L4",
) -> dict[str, Any]:
    """The ``l4_vs_l3`` ablation: one candidate set, two levels, one local provider.

    Only local providers are allowed, so the ablation runs offline. A flip is a candidate whose
    yes/no verdict differs between the levels; an abstention at L4 is counted on its own, not as
    a flip.
    """
    if provider not in _COMPARE_PROVIDERS:
        msg = f"the {L4_VS_L3} ablation runs offline only; got provider {provider!r}"
        raise ValueError(msg)
    low = scan_dataset(dataset, level=baseline, provider=provider, dictionary="supplied")
    high = scan_dataset(dataset, level=candidate, provider=provider, dictionary="supplied")
    before, after = verdicts(low), verdicts(high)
    shared = sorted(before.keys() & after.keys())
    agree = to_yes = to_no = abstained = 0
    for key in shared:
        was, (now, abstain) = before[key][0], after[key]
        if abstain:
            abstained += 1
        elif was == now:
            agree += 1
        elif now is True:
            to_yes += 1
        elif now is False:
            to_no += 1
    decided = len(shared) - abstained
    return {
        "ablation": L4_VS_L3,
        "provider": provider,
        "levels": [baseline, candidate],
        "candidates": len(shared),
        "only_at_baseline": len(before.keys() - after.keys()),
        "only_at_candidate": len(after.keys() - before.keys()),
        "agreement": agree,
        "agreement_rate": round(agree / decided, 4) if decided else None,
        "flips_to_vulnerable": to_yes,
        "flips_to_not_vulnerable": to_no,
        "abstained": abstained,
        "sent": {baseline: _sent(low), candidate: _sent(high)},
    }


def run_detection(
    dataset: str,
    levels: Sequence[str] = (),
    providers: Sequence[str] = (),
    out: str | None = None,
    limit: int | None = None,
    *,
    progress: Callable[[str], None] | None = None,
    engines_only: bool = True,
    controls: RunControls | None = None,
) -> dict[str, Any]:
    """Run the detection experiment and write the results directory.

    Every arm is checked against the configuration, the organisation policy and the consent gate
    before the first scan (``codekavach.eval.scanrun.authorise``). Without ``levels`` a remote
    provider gets real code at the configured level only.

    Returns a small summary (the same numbers as ``results.json``) for the CLI to print.

    Raises:
        ConfigError, EvaluationError, PrivacyRefusal: an arm that may not run; nothing has run.
    """
    controls = controls or RunControls()
    ds = resolve_dataset(dataset).limited(limit)
    chosen_providers = list(providers) or [controls.provider or "mock"]
    chosen_arms = [
        (name, level)
        for name in chosen_providers
        for level in levels_for(ds, controls, name, levels)
    ]
    consents = authorise(ds, controls, chosen_arms)
    say = progress or (lambda _m: None)
    arms: list[ArmResult] = []
    if engines_only:
        say("arm engines-only")
        arms.append(
            evaluate_arm(
                ds,
                scan_dataset(
                    ds,
                    level=ENGINES_LEVEL,
                    llm=False,
                    keep_payloads=False,
                    controls=controls,
                    dictionary="supplied",
                ),
                arm=ENGINES_ONLY,
            )
        )
    for provider, level in chosen_arms:
        say(f"arm {provider} {level}")
        art = scan_dataset(
            ds,
            level=level,
            provider=provider,
            keep_payloads=False,
            controls=controls,
            consent=consents[provider],
            dictionary="supplied",
        )
        arms.append(evaluate_arm(ds, art, arm=f"{provider}@{level}"))
    arms.append(
        ArmResult(
            LLM_RAW,
            None,
            "-",
            0,
            0,
            0,
            0,
            0,
            {},
            skipped_reason=(
                "raw code is never sent by this harness; run it by hand on synthetic fixtures only"
            ),
        )
    )
    results: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": "detection",
        "dataset": {
            "name": ds.name,
            "layout": ds.layout,
            "synthetic": ds.synthetic,
            "vulnerabilities": len(ds.vulnerabilities),
            "controls": len(ds.controls),
        },
        "method": {
            "matcher": "same file, line window 3, same CWE family",
            "llm_filter": "findings the LLM judged not vulnerable are dropped, except for the "
            "mock provider, whose canned verdicts are ignored",
            "precision": "in-scope findings only; out-of-scope findings are counted separately",
            "bootstrap": "1000 resamples of tp/fp/fn units, seed 20260101, 95 percent",
        },
        "provenance": provenance(
            command_line(
                "detection",
                [
                    ("--dataset", dataset),
                    *(("--provider", name) for name in chosen_providers),
                    *(("--level", lv) for lv in dict.fromkeys(lv for _, lv in chosen_arms)),
                    ("--limit", str(limit) if limit is not None else None),
                ],
            ),
            dataset=ds,
            seeds={"scan_salt": "fixed evaluation salt", "bootstrap": BOOTSTRAP_SEED},
        ),
        "arms": [a.__dict__ for a in arms],
    }
    if out:
        directory = Path(out).expanduser()
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "results.json").write_text(
            json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        results["files"] = write_detection_outputs(results, directory)
    return results


def summarise(results: dict[str, Any], out: str | None) -> dict[str, Any]:
    """The compact view the CLI prints; the full numbers are in ``results.json``."""
    rows = []
    for arm in results["arms"]:
        o = arm.get("overall") or {}
        rows.append(
            {
                "arm": arm["arm"],
                "findings": arm["findings"],
                "tp": o.get("tp"),
                "fp": o.get("fp"),
                "fn": o.get("fn"),
                "precision": o.get("precision"),
                "recall": o.get("recall"),
                "f1": o.get("f1"),
                "reviewed": "-" if arm["level"] is None else arm["reviewed"],
                "note": arm.get("skipped_reason") or arm.get("note"),
            }
        )
    return {
        "dataset": results["dataset"]["name"],
        "arms": rows,
        "out": str(Path(out).expanduser()) if out else None,
        "files": results.get("files", []),
    }


def run_detection_eval(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Entry point of ``codekavach eval detection``: run, write, return the compact summary."""
    out = kwargs.get("out") if "out" in kwargs else (args[3] if len(args) > 3 else None)
    return summarise(run_detection(*args, **kwargs), out)
