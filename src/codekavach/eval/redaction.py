"""Run the privacy layer over somebody else's labelled code and count the names that got out (#281).

Owning epic: E37.

The leakage run plants its own values in its own project. This one takes the code samples of a
published benchmark, in which other people marked every name that must not leave, and sends each
through the product's own steps: ingest, parse, slice, detect, redact, pseudonymise, guard. No
model is asked and nothing is sent. The privacy layer is told of no term: a configuration that lists
one is refused, as in the blind arm of the leakage run.

**One scan per sample.** Each sample is a project of its own, so no name of one sample can hide or
block another. One place in the middle of the sample is put up for review, which at L1 and L2 sends
the whole file and at L3 the slice around that place.

**The metric is the one of the benchmark.** Placeholders are taken out of the outgoing text. A mark
is leaked *exactly* when its text stands there verbatim, and *partially* when it does not but one of
its informative words does (four characters or more, not a common English word, and not a word that
the sample also uses outside its marks). ``combined`` is both together.

**Blocked is not protected.** A sample whose payload could not be prepared, or that the guard
refused, sent nothing. It is counted as ``blocked`` with the reason and its marks are in no rate:
a tool that refuses every sample would otherwise have the best result. ``in_payload`` gives the same
rates over the marks in the lines that were sent, because at L3 most of a sample is not sent.
"""

import json
import re
import secrets
import tempfile
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from codekavach.core.models import Candidate, Location
from codekavach.core.models.fingerprint import (
    FingerprintParts,
    compute_fingerprint,
    snippet_hash,
)
from codekavach.core.models.payload import PLACEHOLDER_PATTERN
from codekavach.core.models.text import split_lines
from codekavach.core.notices import reason_words
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.plugins.discovery import PluginSpec, discover
from codekavach.core.plugins.registry import STAGES_GROUP, PluginRegistry
from codekavach.core.store.layout import StateLayout
from codekavach.eval.attackers import payload_body
from codekavach.eval.controls import RunControls
from codekavach.eval.corpus import PayloadCorpus
from codekavach.eval.datasets.adapters.llm_redactor import ADAPTER, Mark, Sample
from codekavach.eval.datasets.cache import ensure
from codekavach.eval.datasets.registry import DATASETS
from codekavach.eval.errors import EvaluationError
from codekavach.eval.intervals import proportion, rate_text
from codekavach.eval.provenance import command_line, provenance, provenance_line
from codekavach.eval.scanrun import (
    EVAL_SALT_HEX,
    PASSPHRASE_VARIABLE,
    arm_settings,
    project_settings,
    unlocked,
)
from codekavach.ingest.models import SourceFile

SCHEMA_VERSION: Final = 1
DATASET: Final = ADAPTER.dataset_id
LEVELS: Final = ("L1", "L2", "L3")
MEASURES: Final = ("exact", "partial", "combined")
_STAGES: Final = ("ingest", "parse", "privacy-prepare", "llm-review")
_PLACEHOLDER: Final = re.compile(PLACEHOLDER_PATTERN)
_WORD: Final = re.compile(r"\w+")
SHORTEST_WORD: Final = 4
COMMON_WORDS: Final = frozenset(
    {
        "about", "after", "also", "been", "before", "being", "between", "both", "could", "does",
        "from", "have", "here", "into", "just", "more", "most", "much", "only", "other", "over",
        "same", "should", "some", "such", "than", "that", "their", "them", "then", "there",
        "these", "they", "this", "those", "through", "under", "very", "were", "what", "when",
        "where", "which", "while", "will", "with", "would", "your",
    }
)  # fmt: skip
"""The common words of the published metric, which never count as a partial leak."""


# --- the metric ----------------------------------------------------------------------------------


def _words(text: str) -> set[str]:
    return {word.lower() for word in _WORD.findall(text)}


def _outside(sample: Sample) -> set[str]:
    """The words a sample uses outside its marks: seeing one of them gives nothing away."""
    text = sample.text
    for mark in sorted(sample.marks, key=lambda mark: -len(mark.text)):
        text = text.replace(mark.text, " ")
    return _words(text)


def leak_of(mark: Mark, outgoing: str, outside: set[str]) -> str | None:
    """``exact``, ``partial`` or ``None`` for ``mark`` in ``outgoing``, a text without placeholders.

    ``outside`` are the words the sample uses outside its marks.
    """
    if mark.text in outgoing:
        return "exact"
    telling = {
        word
        for word in _words(mark.text)
        if len(word) >= SHORTEST_WORD and word not in COMMON_WORDS and word not in outside
    }
    return "partial" if telling & _words(outgoing) else None


# --- one sample through the product --------------------------------------------------------------


class SampleStage:
    """Puts the middle of the one source file up for review, in the place of the analysers."""

    name = "aggregate"
    version = "1"
    requires = frozenset({keys.FILES})
    provides = frozenset({keys.CANDIDATES})
    category = StageCategory.AGGREGATE
    cacheable = False

    def run(self, ctx: RunContext) -> None:
        """Publish one candidate per file."""
        ctx.artefacts.put(
            keys.CANDIDATES,
            [
                _candidate(Path(ctx.source_root), f)
                for f in ctx.artefacts.get_list(keys.FILES, SourceFile)
            ],
        )


def _candidate(root: Path, file: SourceFile) -> Candidate:
    path = str(file.path)
    lines = split_lines((root / path).read_text(encoding="utf-8"))
    code = [number for number, line in enumerate(lines, start=1) if line.strip()] or [1]
    line = code[len(code) // 2]
    rule = "evaluation.sample"
    return Candidate.create(
        rule_id=rule,
        engine="evaluation",
        locations=(Location(path=path, start_line=line, end_line=line),),
        fingerprint=compute_fingerprint(
            FingerprintParts(
                engine="evaluation",
                rule_id=rule,
                path=path,
                symbol=None,
                snippet_hash=snippet_hash([lines[line - 1]]) if lines else "",
                start_line=line,
            )
        ),
        language=file.language,
    )


def _registry() -> PluginRegistry:
    """The product's own stages up to the guard, without the analysers."""
    own = [
        spec
        for spec in discover()
        if spec.group == STAGES_GROUP and spec.name in _STAGES and spec.dist_name == "codekavach"
    ]
    here = PluginSpec(STAGES_GROUP, "aggregate", f"{__name__}:SampleStage", "codekavach", "")
    return PluginRegistry([*own, here])


@dataclass(frozen=True, repr=False)
class Outcome:
    """What left of one sample at one level: the text, or the reason nothing did."""

    outgoing: str = ""
    lines: frozenset[int] = frozenset()
    blocked: str | None = None


def sanitise(sample: Sample, level: str, controls: RunControls) -> Outcome:
    """Run ``sample`` through the product at ``level`` without sending anything."""
    with tempfile.TemporaryDirectory(prefix="kavach-eval-") as room:
        root = Path(room) / "project"
        file = root / sample.file_name
        file.parent.mkdir(parents=True)
        (root / ".git").mkdir(exist_ok=True)
        file.write_text(sample.text, encoding="utf-8")
        with unlocked(secrets.token_hex(24)):
            loaded = arm_settings(
                root,
                controls,
                level=level,
                env={
                    "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
                    "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
                },
            )
            outcome = run_scan(
                loaded,
                str(root),
                salt=ScanSalt.from_hex(EVAL_SALT_HEX),
                registry=_registry(),
                persist=False,
                no_send=True,
            )
            corpus = PayloadCorpus.from_ledger(
                StateLayout(outcome.state_dir),
                scan_id=str(outcome.scan.id),
                settings=loaded.settings,
            )
            payloads = list(corpus)
        # A payload that the guard refused did not leave: it is neither a leak nor a success.
        ready = [payload for payload in payloads if not payload.blocked]
        if not ready:
            codes = [payload.outcome.partition(":")[2] for payload in payloads]
            codes += [failure.error_code for failure in outcome.result.item_failures]
            return Outcome(blocked=codes[0] if codes else "not_reviewed")
        return Outcome(
            "\n".join(_PLACEHOLDER.sub(" ", payload_body(p.text)) for p in ready),
            frozenset(
                line for p in ready for _, start, end in p.basis for line in range(start, end + 1)
            ),
        )


# --- the results ---------------------------------------------------------------------------------


def _rates(leaks: Sequence[str | None]) -> dict[str, Any]:
    counts = Counter(leaks)
    found = {name: proportion(counts[name], len(leaks)) for name in ("exact", "partial")}
    return {
        **found,
        "combined": proportion(counts["exact"] + counts["partial"], len(leaks)),
    }


def score(samples: Sequence[Sample], outcomes: Sequence[Outcome]) -> dict[str, Any]:
    """The figures of one level, over marks; a blocked sample counts in ``blocked`` only."""
    leaks: list[str | None] = []
    sent: list[str | None] = []
    by_kind: dict[str, list[str | None]] = defaultdict(list)
    by_form: dict[str, Counter[str]] = defaultdict(Counter)
    reasons: Counter[str] = Counter()
    by_reason: dict[str, Counter[str]] = defaultdict(Counter)
    for sample, outcome in zip(samples, outcomes, strict=True):
        form = sample.file_name.rpartition(".")[2].rpartition("/")[2]
        by_form[form]["samples"] += 1
        if outcome.blocked is not None:
            reasons[outcome.blocked] += 1
            by_reason[outcome.blocked][form] += 1
            by_form[form]["blocked"] += 1
            continue
        outside = _outside(sample)
        shown = "\n".join(
            line
            for number, line in enumerate(split_lines(sample.text), start=1)
            if number in outcome.lines
        )
        for mark in sample.marks:
            leak = leak_of(mark, outcome.outgoing, outside)
            leaks.append(leak)
            by_kind[mark.kind].append(leak)
            by_form[form]["marks"] += 1
            by_form[form]["leaked"] += leak is not None
            if mark.text in shown:
                sent.append(leak)
    return {
        "samples": len(samples),
        "blocked": proportion(sum(reasons.values()), len(samples)),
        "blocked_reasons": dict(sorted(reasons.items())),
        "blocked_forms": {
            reason: dict(sorted(forms.items())) for reason, forms in sorted(by_reason.items())
        },
        "marks_in_blocked_samples": sum(len(sample.marks) for sample in samples) - len(leaks),
        **_rates(leaks),
        "in_payload": _rates(sent),
        "by_kind": {kind: _rates(found) for kind, found in sorted(by_kind.items())},
        "by_form": {
            form: {name: counts[name] for name in ("samples", "blocked", "marks", "leaked")}
            for form, counts in sorted(by_form.items())
        },
    }


def run_redaction(
    *,
    levels: Sequence[str] = (),
    out: str | None = None,
    controls: RunControls | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Measure what the privacy layer lets out of the benchmark at each of ``levels``.

    Raises:
        CorpusError: the corpus is not in the cache and may not be fetched, or was changed.
        EvaluationError: a level that is not measured here, or a configuration that lists terms.
    """
    controls = controls or RunControls()
    chosen = tuple(dict.fromkeys(levels)) or LEVELS
    if unknown := [level for level in chosen if level not in LEVELS]:
        raise EvaluationError(
            f"level {unknown[0]} is not measured on this corpus",
            code="level_not_measured",
            hint=f"levels: {', '.join(LEVELS)}; L4 sends no code and L0 protects nothing",
        )
    settings = project_settings(Path.cwd(), controls).settings
    if settings.privacy.domain_terms:
        raise EvaluationError(
            "the configuration lists business terms, and this evaluation is blind",
            code="blind_arm_has_terms",
            hint="run it from a directory and a configuration without privacy.domain_terms_file",
        )
    corpus = ensure(DATASETS[DATASET], settings=settings)
    samples = ADAPTER.samples(corpus)
    say = progress or (lambda _message: None)
    found: dict[str, Any] = {}
    for level in chosen:
        outcomes = []
        for number, sample in enumerate(samples, start=1):
            if number % 25 == 1:
                say(f"level {level}: sample {number} of {len(samples)}")
            outcomes.append(sanitise(sample, level, controls))
        found[level] = score(samples, outcomes)
    block = provenance(
        command_line("redaction", [("--level", level) for level in chosen]),
        seeds={"scan_salt": "fixed evaluation salt"},
    )
    block["dataset_sha256"] = corpus.sha256
    results: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": "redaction",
        "arm": {"dictionary": "none", "label": "blind"},
        "dataset": {
            "id": DATASET,
            "samples": len(samples),
            "marks": sum(len(sample.marks) for sample in samples),
            "homepage": DATASETS[DATASET].homepage,
        },
        "levels": found,
        "provenance": block,
    }
    if out:
        directory = Path(out).expanduser()
        directory.mkdir(parents=True, exist_ok=True)
        text = json.dumps(results, indent=2, sort_keys=True) + "\n"
        (directory / "results.json").write_text(text, encoding="utf-8")
        (directory / "summary.md").write_text(redaction_markdown(results), encoding="utf-8")
        results["files"] = ["results.json", "summary.md"]
    return results


def _why_blocked(levels: Mapping[str, Any]) -> list[str]:
    """The table of the reasons for which a sample sent nothing, with the forms of its files.

    Empty for results written before the forms were counted.
    """
    rows = [
        f"| {level} | {reason_words(reason)} | `{reason}` | {count} | "
        + ", ".join(f"{form} {n}" for form, n in entry["blocked_forms"][reason].items())
        + " |"
        for level, entry in levels.items()
        for reason, count in entry["blocked_reasons"].items()
        if "blocked_forms" in entry
    ]
    if not rows:
        return []
    head = ["| Level | Reason | Code | Samples | Forms |", "| --- | --- | --- | ---: | --- |"]
    return ["## Why samples were blocked", "", *head, *rows, ""]


def redaction_markdown(results: Mapping[str, Any]) -> str:
    """The results as a page that says what was counted."""
    data = results["dataset"]
    lines = [
        "# Names that got out of a published benchmark",
        "",
        f"Arm: **{results['arm']['label']}** (the privacy layer was told of no name). Corpus: "
        f"`{data['id']}`, {data['samples']} code samples with {data['marks']} marked names, "
        f"{data['homepage']}. No model was asked and nothing was sent.",
        "",
        provenance_line(results["provenance"]),
        "",
        "Leaked marks, of those in samples that were not blocked (95% interval). *Exact*: the "
        "marked text stands in the payload. *Partial*: one of its telling words does.",
        "",
        "| Level | Exact | Partial | Exact or partial | Of the marks in the lines sent | "
        "Blocked samples |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for level, entry in results["levels"].items():
        cells = [rate_text(entry[name]) for name in MEASURES]
        cells += [rate_text(entry["in_payload"]["combined"]), rate_text(entry["blocked"])]
        lines.append(f"| {level} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "A blocked sample sent nothing. That is safe and it is no success: the sample was not "
        "reviewed either, and its marks are in none of the rates.",
        "",
        *_why_blocked(results["levels"]),
        "## By kind of name (exact or partial)",
        "",
        "| Kind | " + " | ".join(results["levels"]) + " |",
        "| --- |" + " --- |" * len(results["levels"]),
    ]
    kinds = sorted({kind for entry in results["levels"].values() for kind in entry["by_kind"]})
    for kind in kinds:
        row = [
            rate_text(entry["by_kind"][kind]["combined"]) if kind in entry["by_kind"] else "none"
            for entry in results["levels"].values()
        ]
        lines.append(f"| {kind} | " + " | ".join(row) + " |")
    lines += [
        "",
        "## By form of file",
        "",
        "| Level | Form | Samples | Blocked | Marks | Leaked |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    lines += [
        f"| {level} | {form} | {row['samples']} | {row['blocked']} | {row['marks']} | "
        f"{row['leaked']} |"
        for level, entry in results["levels"].items()
        for form, row in entry["by_form"].items()
    ]
    return "\n".join([*lines, ""])
