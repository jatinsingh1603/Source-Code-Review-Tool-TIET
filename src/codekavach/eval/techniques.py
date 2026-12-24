"""What each pseudonymisation technique costs and buys, measured (E26-02, #280).

Owning epic: E26.

Each technique of E26-02 changes what a payload shows: number bucketing, enumeration tokens, the
security vocabulary keep-list, the structure perturbations and role hints. ``measure`` scans a
labelled dataset with the technique on and off at one level and compares the two arms:

* precision, recall and F1 of the arm with the technique on;
* the verdict-flip rate: of the candidates reviewed in both arms, the share whose yes/no verdict
  differs;
* the disclosure change: the relative change in the number of distinct words and numbers a reader
  of the payloads sees, summed over the payloads. The running number of a pseudonym is left out, so
  a renamed name counts once per kind. Negative means that less is visible;
* the change in characters sent.

A setting that both arms share is scanned once. **With the mock provider the run checks the
pipeline and the disclosure figures only**: its verdicts carry no judgement, so precision, recall,
F1 and flips say nothing about what a model would do. The report says so.

``docs/research/notes/pseudonymisation-techniques.md`` is this report over the committed results;
``tools/research/technique_report.py`` writes it.
"""

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from codekavach.config.merge import deep_merge
from codekavach.eval.attackers import payload_body
from codekavach.eval.controls import RunControls
from codekavach.eval.datasets.layouts import Dataset, resolve_dataset
from codekavach.eval.detection import BOOTSTRAP_SEED, evaluate_arm, verdicts
from codekavach.eval.provenance import command_line, provenance, provenance_line
from codekavach.eval.scanrun import (
    ScanArtifacts,
    arm_settings,
    authorise,
    check_provider,
    scan_dataset,
    variant_refusal,
)

REPORT_PATH: Final = Path("docs/research/notes/pseudonymisation-techniques.md")
RESULTS_PATH: Final = Path("docs/research/results/kavachbank-mock/techniques/results.json")
NOT_MEASURED: Final = "not measured"
SCHEMA_VERSION: Final = 1
DEFAULT_LEVEL: Final = "L3"
_TOKEN: Final = re.compile(r"[^\W\d]\w*|\d[\w.]*")
_NUMBERED: Final = re.compile(r"_\d+$")
_PYTHON_ONLY: Final = "it applies to Python only, a payload in another language is unchanged"
MOCK_CAVEAT: Final = (
    "The provider was `mock`, whose answers carry no judgement: this run checks the pipeline and "
    "the disclosure figures only. Precision, recall, F1 and verdict flips say nothing about what "
    "a model would do with the technique."
)


@dataclass(frozen=True, slots=True)
class Technique:
    """One technique: its arms as configuration overrides, and what it costs and buys."""

    id: str
    title: str
    on: dict[str, Any]
    off: dict[str, Any]
    buys: str
    costs: str


def _literals(**values: Any) -> dict[str, Any]:
    return {"privacy": {"literals": values}}


def _perturb(name: str, value: bool) -> dict[str, Any]:
    return {"privacy": {"perturb": {name: value}}}


TECHNIQUES: Final[tuple[Technique, ...]] = (
    Technique(
        "number-buckets",
        "Number bucketing",
        _literals(numeric_mode="bucket"),
        _literals(numeric_mode="keep"),
        "business thresholds and rates are not sent as written",
        "a finding whose evidence is a specific threshold cannot be judged by the model",
    ),
    Technique(
        "enum-tokens",
        "Enumeration tokens",
        _literals(enum_mode="pseudonymise"),
        _literals(enum_mode="keep"),
        "role and status vocabulary is not sent; equal values still compare equal",
        "authorisation findings lose the meaning of a role name",
    ),
    Technique(
        "security-keeplist",
        "Security vocabulary keep-list",
        _literals(security_vocabulary_keeplist=True),
        _literals(security_vocabulary_keeplist=False),
        "admin, owner and similar generic words help authorisation triage",
        "a deliberate disclosure of the client's role vocabulary where it is generic",
    ),
    Technique(
        "role-hints",
        "Role hints in pseudonyms",
        {"privacy": {"pseudonym": {"role_hints": True}}},
        {"privacy": {"pseudonym": {"role_hints": False}}},
        "the model sees which names carry credentials or tainted data",
        "analysis-derived roles disclose what the local analysis concluded",
    ),
    Technique(
        "normalise-layout",
        "Layout normalisation",
        _perturb("normalise_layout", True),
        _perturb("normalise_layout", False),
        "removes the author's indentation and spacing style",
        "none expected for detection; to be measured",
    ),
    Technique(
        "reorder-statements",
        "Reordering independent statements",
        _perturb("reorder_independent_statements", True),
        _perturb("reorder_independent_statements", False),
        "breaks statement-order fingerprints outside the candidate's own code",
        "context lines move, which may confuse a model reading the slice top to bottom",
    ),
    Technique(
        "elide-dead-context",
        "Eliding dead context",
        _perturb("elide_dead_context", True),
        _perturb("elide_dead_context", False),
        "less unrelated code leaves the machine",
        f"the model no longer sees how unrelated lines set the scene; {_PYTHON_ONLY}",
    ),
    Technique(
        "inline-helpers",
        "Inlining neutral helpers",
        _perturb("inline_neutral_helpers", True),
        _perturb("inline_neutral_helpers", False),
        "the number and arity of small helpers stop being a fingerprint",
        f"a model reads longer functions than the author wrote; {_PYTHON_ONLY}",
    ),
    Technique(
        "outline-blocks",
        "Outlining neutral blocks",
        _perturb("outline_neutral_blocks", True),
        _perturb("outline_neutral_blocks", False),
        "a distinctive block shape stops being a fingerprint",
        f"a model has to follow one more call; {_PYTHON_ONLY}",
    ),
)


def _figure(row: Mapping[str, Any], key: str) -> str:
    value = row.get(key)
    if value is None:
        return NOT_MEASURED
    return f"{value:+.3f}" if key in {"disclosure", "characters"} else f"{value:.3f}"


def render_report(results: Mapping[str, Any] | None = None) -> str:
    """The Markdown report; a technique without a measurement says so in every column."""
    measured: Mapping[str, Any] = results["techniques"] if results else {}
    lines = ["# Pseudonymisation techniques: what each costs and buys", ""]
    if results:
        lines += [
            f"Measured on `{results['dataset']['name']}` at {results['level']} with the provider "
            f"`{results['provider']}`. {provenance_line(results['provenance'])}",
            "",
            *([MOCK_CAVEAT, ""] if results["provider"] == "mock" else []),
        ]
    lines += [
        "Precision, recall and F1 are those of the arm with the technique on; F1 off is the other "
        "arm. Verdict flips: the share of candidates reviewed in both arms whose verdict differs. "
        "Disclosure: the relative change, on against off, in the number of distinct words and "
        "numbers visible, summed over the payloads. Characters: the relative change in the text "
        "sent.",
        "",
        "| Technique | Precision | Recall | F1 | F1 off | Verdict flips | Disclosure | "
        "Characters |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in TECHNIQUES:
        row = measured.get(item.id, {})
        keys = ("precision", "recall", "f1", "f1_off", "flip_rate", "disclosure", "characters")
        lines.append(f"| {item.title} | " + " | ".join(_figure(row, key) for key in keys) + " |")
    same = [t.title for t in TECHNIQUES if measured.get(t.id, {}).get("payloads_changed") is False]
    if same:
        lines += [
            "",
            f"Without effect here, because no payload of this dataset changed: {', '.join(same)}.",
        ]
    for item in TECHNIQUES:
        if reason := measured.get(item.id, {}).get("skipped_reason"):
            lines += ["", f"{item.title} was not measured: {reason}."]
        if note := measured.get(item.id, {}).get("note"):
            lines += ["", f"{item.title}, read with care: {note}."]
    lines.append("")
    for item in TECHNIQUES:
        lines += [
            f"## {item.title}",
            "",
            f"Buys: {item.buys}. Costs: {item.costs}.",
            "",
            f"Arm on: `{item.on}`; arm off: `{item.off}`.",
            "",
        ]
    return "\n".join(lines)


def _visible(art: ScanArtifacts) -> tuple[int, int]:
    """Distinct words and numbers, summed over the payloads, and characters."""
    sent = [p for p in art.payloads if not p.blocked]
    words = sum(
        len({_NUMBERED.sub("", token) for token in _TOKEN.findall(payload_body(p.text))})
        for p in sent
    )
    return words, sum(len(p.text) for p in sent)


def _change(on: int, off: int) -> float | None:
    return round((on - off) / off, 4) if off else None


def _flip_rate(on: ScanArtifacts, off: ScanArtifacts) -> float | None:
    before, after = verdicts(off), verdicts(on)
    shared = [
        key
        for key in before.keys() & after.keys()
        if before[key][0] is not None and after[key][0] is not None
    ]
    if not shared:
        return None
    return round(sum(before[key][0] != after[key][0] for key in shared) / len(shared), 4)


def _compare(dataset: Dataset, on: ScanArtifacts, off: ScanArtifacts) -> dict[str, Any]:
    first, second = evaluate_arm(dataset, on, arm="on"), evaluate_arm(dataset, off, arm="off")
    scores = first.overall
    words, characters = _visible(on)
    words_off, characters_off = _visible(off)
    return {
        "precision": scores["precision"],
        "recall": scores["recall"],
        "f1": scores["f1"],
        "f1_off": second.overall["f1"],
        "flip_rate": _flip_rate(on, off),
        "disclosure": _change(words, words_off),
        "characters": _change(characters, characters_off),
        "payloads_changed": {p.payload_hash for p in on.payloads}
        != {p.payload_hash for p in off.payloads},
        "note": first.note or second.note,
    }


def measure(
    dataset: str = "kavachbank",
    provider: str | None = None,
    level: str | None = None,
    *,
    controls: RunControls | None = None,
    techniques: tuple[Technique, ...] = TECHNIQUES,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Scan ``dataset`` with each technique on and off and return the figures.

    Raises:
        ConfigError, EvaluationError, PrivacyRefusal: a scan that may not run; nothing has run.
    """
    controls = controls or RunControls()
    say = progress or (lambda _m: None)
    ds = resolve_dataset(dataset)
    used = provider or controls.provider or "mock"
    at = level or controls.level or DEFAULT_LEVEL
    check_provider(ds, controls, used)
    refused = {  # decided before the first scan, so that a locked setting cannot end the run
        item.id: next(
            filter(
                None,
                (
                    variant_refusal(ds, controls, level=at, provider=used, extra=arm)
                    for arm in (item.on, item.off)
                ),
            ),
            None,
        )
        for item in techniques
    }
    arms = 2 * sum(reason is None for reason in refused.values())
    note = f"up to {arms} scans, each with one setting changed"
    consent = authorise(ds, controls, [(used, at)], note=note)[used]
    scans: dict[str, ScanArtifacts] = {}

    def scan(overrides: dict[str, Any]) -> ScanArtifacts:
        privacy = arm_settings(
            ds.root, controls, level=at, provider=used, extra=overrides
        ).settings.privacy
        key = json.dumps(privacy.model_dump(mode="json"), sort_keys=True, default=str)
        if key not in scans:
            say(f"scan {len(scans) + 1}: {json.dumps(overrides['privacy'])}")
            scans[key] = scan_dataset(
                ds,
                level=at,
                provider=used,
                extra=deep_merge({}, overrides),
                controls=controls,
                consent=consent,
                dictionary="supplied",
            )
        return scans[key]

    figures = {
        item.id: {"skipped_reason": refused[item.id]}
        if refused[item.id]
        else _compare(ds, scan(item.on), scan(item.off))
        for item in techniques
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "techniques",
        "dataset": {"name": ds.name, "synthetic": ds.synthetic},
        "provider": used,
        "level": at,
        "pipeline_only": used == "mock",
        "scans": len(scans),
        "techniques": figures,
        "provenance": provenance(
            command_line(
                "techniques", [("--dataset", dataset), ("--provider", used), ("--level", at)]
            ),
            dataset=ds,
            seeds={"scan_salt": "fixed evaluation salt", "bootstrap": BOOTSTRAP_SEED},
        ),
    }


def run_technique_report(*, out: str | None = None, **kwargs: Any) -> dict[str, Any]:
    """Entry point of ``codekavach eval techniques``: measure, and write only where ``out`` says.

    Without ``out`` nothing is written; the figures are returned for the terminal.
    """
    results = measure(**kwargs)
    if out:
        directory = Path(out).expanduser()
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "results.json").write_text(
            json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (directory / "summary.md").write_text(
            render_report(results), encoding="utf-8", newline="\n"
        )
        results["files"] = ["results.json", "summary.md"]
    return {
        "dataset": results["dataset"]["name"],
        "provider": results["provider"],
        "level": results["level"],
        "measured": sum(1 for row in results["techniques"].values() if "f1" in row),
        "techniques": [
            {"technique": item.id, **results["techniques"][item.id]}
            for item in TECHNIQUES
            if item.id in results["techniques"]
        ],
        "note": MOCK_CAVEAT if results["pipeline_only"] else None,
        "files": results.get("files", []),
    }
