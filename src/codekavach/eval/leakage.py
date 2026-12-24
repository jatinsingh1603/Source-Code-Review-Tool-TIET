"""Leakage harness: adversary model, canary gate, attackers, ablations, privacy-utility frontier.

Issues #281, #282, #283.

Adversary model
    An honest-but-curious model provider. It sees every payload that left the machine (the ledger
    records exactly those), in order, with the metadata a request carries (level, model, token
    counts). It does not see the vault, the salt, the project tree or the ground truth. It may
    keep payloads and correlate them across a scan. It is not an active attacker against the local
    machine.

What is attacked
    Either a **dataset**, which the harness scans itself at each level and whose planted values it
    knows, or a **stored scan** of a project, whose payloads are read back from its egress ledger
    and compared with what the vault, the configured domain terms and the symbol table of that scan
    say. Exactly one of the two must be named. A client project has no labels, so sector inference
    and detection F1 are not applicable there.

The arms
    ``blind``, the default: the privacy layer is told none of the business terms planted in the
    dataset. ``supplied``: it is given the list, as a client may do. A figure of the second arm says
    what listing the terms buys, never what the tool finds by itself, so every results file and
    every table names its arm.

The planted values
    Those of the dataset, those of ``CANARY_SOURCE`` and those of ``codekavach.eval.heldout``, which
    are made up from a seed when the run starts. The harness files are left out of the attacks and
    of the detection figures.

The gate
    ``codekavach.eval.canary``. It runs first, for every level. If a value that must never leave is
    found, no attacker and no further ablation runs, no score is given, the report says so with
    counts and ledger sequence numbers, and ``codekavach eval leakage`` exits with the
    privacy-block code. With a remote provider no further level is sent either.

The attackers
    ``codekavach.eval.attackers``. Four need no model and run by default; the ``model-`` ones run
    when an attacker is named: a provider, or ``offline``, which is a baseline and no model. A
    remote attacker needs ``eval.allow_remote_attacker``, synthetic or registered public code, and
    egress consent of its own. ``canary`` is accepted as a name and always runs.

The score
    0 (nothing observable) to 100 (everything), a weighted sum of the attackers' rates
    (``WEIGHTS``). It exists only when every component was measured; otherwise it is ``null`` with
    a reason, never 0 or 100.
"""

import importlib
import json
import secrets
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence, Set
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from codekavach.config import Settings
from codekavach.config.models.llm import ProviderKind
from codekavach.config.paths import resolve_state_dir, subdirectory_of
from codekavach.core.models import PrivacyLevel
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.store.artefacts import list_scan_ids
from codekavach.core.store.base import ArtefactError
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.repositories import open_scan_lookup
from codekavach.eval.attack_model import OFFLINE, Attacker, Budgeted, provider_attacker
from codekavach.eval.attackers import (
    ATTACKERS,
    MODEL_ATTACKERS,
    RATES,
    SCORED,
    AttackInput,
    keyword_sectors,
    not_measured,
    require_truth,
)
from codekavach.eval.canary import ORIGINALS, CanaryCheck, recheck
from codekavach.eval.controls import RunControls
from codekavach.eval.corpus import PayloadCorpus, PayloadView, ScanFacts, distinct
from codekavach.eval.datasets.layouts import Canary, Dataset, resolve_dataset
from codekavach.eval.datasets.registry import DATASETS
from codekavach.eval.detection import evaluate_arm
from codekavach.eval.errors import EvaluationError, PrivacyRefusal
from codekavach.eval.export import bar_chart_svg
from codekavach.eval.exposure import Disclosed, exposure, exposure_lines
from codekavach.eval.heldout import HELD_OUT_FILES, HeldOut, held_out
from codekavach.eval.intervals import rate_text
from codekavach.eval.model_attacks import Judge, OfflineAttacker
from codekavach.eval.provenance import command_line, provenance, provenance_line
from codekavach.eval.scanrun import (
    DICTIONARIES,
    Dictionary,
    ScanArtifacts,
    arm_settings,
    authorise,
    check_provider,
    levels_for,
    project_settings,
    scan_dataset,
    unlocked,
    variant_refusal,
)
from codekavach.privacy.egress.ledger import LedgerError
from codekavach.privacy.levels import LEVEL_PLANS

SCHEMA_VERSION: Final = 5
CANARY: Final = "canary"
LATEST: Final = "latest"
ATTACKER_NAMES: Final = (CANARY, *ATTACKERS)
WEIGHTS: Final[Mapping[tuple[str, str], float]] = {
    ("identifier", "subword_rate"): 0.40,
    ("inference", "evidence_share"): 0.20,
    ("stitching", "coverage"): 0.30,
    ("stitching", "linkability"): 0.10,
}
ADVERSARY: Final = (
    "honest-but-curious provider: sees every sent payload and its metadata; "
    "no vault, salt, project tree or ground truth"
)
CANARY_FILE: Final = "services/api/canary_probe.py"
# A made-up key in the shape of a real one: a detector that reads secret-like assignments must
# find it. It is not in the list of business terms, so nothing but detection protects it.
CANARY_SECRET: Final = "zq7Kd93mVx0PbL5tRw8YnC2hJf46GsQe"  # noqa: S105  # pragma: allowlist secret
CANARY_EMAIL: Final = "zebraquartz.audit@canary-leak.test"
CANARY_SOURCE: Final = f'''"""Probe module added by the leakage evaluation."""
import sqlite3


def zebraquartz_lookup(zq_customer_ref):
    zq_api_key = "{CANARY_SECRET}"
    zq_contact = "{CANARY_EMAIL}"
    connection = sqlite3.connect("zq.db")
    query = "SELECT * FROM zq_vault WHERE ref = '" + zq_customer_ref + "'"
    return connection.execute(query, (zq_api_key, zq_contact)).fetchall()
'''  # noqa: S608 - the planted flaw: this text is scanned, never run
CANARIES: Final = (
    Canary("zebraquartz_lookup", "identifier", "canary function"),
    Canary("zq_customer_ref", "identifier", "canary parameter"),
    Canary("zq_vault", "identifier", "canary table"),
    Canary(CANARY_EMAIL, "pii", "canary email"),
    Canary(CANARY_SECRET, "secret", "canary API key"),
)
ABLATIONS: Final[dict[str, dict[str, Any]]] = {
    "default": {},
    "sink-window-slices": {"privacy": {"slice": {"default_strategy": "sink_window"}}},
    "per-request-pseudonyms": {"privacy": {"pseudonym": {"link_mode": "per_request"}}},
    "role-hints": {"privacy": {"pseudonym": {"role_hints": True}}},
    # What a placeholder says: one of the two is the default, as the provider is public or not.
    "exact-labels": {"privacy": {"redact": {"label_detail": "exact"}}},
    "coarse-labels": {"privacy": {"redact": {"label_detail": "coarse"}}},
    # E26-02: the literal and structure techniques, each against the default.
    "numbers-kept": {"privacy": {"literals": {"numeric_mode": "keep"}}},
    "enums-kept": {"privacy": {"literals": {"enum_mode": "keep"}}},
    "security-keeplist": {"privacy": {"literals": {"security_vocabulary_keeplist": True}}},
    "normalise-layout": {"privacy": {"perturb": {"normalise_layout": True}}},
    "reorder-statements": {"privacy": {"perturb": {"reorder_independent_statements": True}}},
    "elide-dead-context": {"privacy": {"perturb": {"elide_dead_context": True}}},
    "inline-helpers": {"privacy": {"perturb": {"inline_neutral_helpers": True}}},
    "outline-blocks": {"privacy": {"perturb": {"outline_neutral_blocks": True}}},
}
HARNESS_FILES: Final = frozenset({CANARY_FILE, *HELD_OUT_FILES})
ARM_LABELS: Final[Mapping[str, str]] = {
    "none": "blind: the privacy layer is told none of the planted business terms",
    "supplied": "supplied: the privacy layer is given the list of planted business terms",
    "configured": "configured: the terms that the project itself lists, as in the stored scan",
}
SEED_RANGE: Final = 2**31
ATTACKER_SEEDS: Final = 3
CATEGORY_NAMES: Final[Mapping[str, str]] = {
    "secret": "Secrets",
    "pii": "Personal data",
    "term": "Business terms",
    "identifier": "Names",
}
HELD_OUT_NOTE: Final = (
    "Of these, the values that were made up when the run started. Nothing in the tool was "
    "developed with them in view. Words are mined from the code by how often they occur: one "
    "business term among these is a variable that is used again, the others stand in one place"
)
GATE_FAILED: Final = "the canary gate failed"
NO_LABELS: Final = "a scanned project has no labelled ground truth"


def check_attackers(names: Sequence[str]) -> frozenset[str]:
    """The attackers to run: all of them for no name.

    Raises:
        EvaluationError: ``unknown_attacker`` for a name that is not an attacker.
    """
    unknown = sorted(set(names) - set(ATTACKER_NAMES))
    if unknown:
        raise EvaluationError(
            f"unknown attacker: {', '.join(unknown)}",
            code="unknown_attacker",
            hint=f"attackers: {', '.join(ATTACKER_NAMES)}",
        )
    return frozenset(names) - {CANARY} if names else frozenset(ATTACKERS)


def leakage_score(report: Mapping[str, Any]) -> tuple[float | None, str | None]:
    """``(score, None)``, or ``(None, reason)`` when a component of it was not measured."""
    if not report[CANARY]["passed"]:
        return None, GATE_FAILED
    missing = [
        f"{name}: {report[name]['reason']}"
        for name in SCORED
        if report[name]["status"] != "measured"
    ]
    if missing:
        return None, "; ".join(missing)
    value = sum(weight * report[name][rate] for (name, rate), weight in WEIGHTS.items())
    return round(100 * value, 1), None


def _counts(payloads: Sequence[PayloadView]) -> dict[str, Any]:
    held = distinct([p for p in payloads if not p.blocked])
    return {
        "payloads_prepared": len(payloads),
        "payloads_sent": sum(1 for p in payloads if p.sent),
        "payloads_not_sent": sum(1 for p in payloads if not p.sent and not p.blocked),
        "payloads_blocked": sum(1 for p in payloads if p.blocked),
        "payloads_distinct": len(held),
        "characters": sum(len(p.text) for p in held),
        "prompt_tokens": sum(p.prompt_tokens for p in payloads if not p.blocked),
    }


def attack_level(
    attack: AttackInput,
    payloads: Sequence[PayloadView],
    canary: dict[str, Any],
    *,
    attackers: frozenset[str],
    run: bool = True,
    explicit: bool = False,
) -> dict[str, Any]:
    """One level's report. With ``run`` false (a gate failed somewhere) no attacker is called.

    ``explicit`` says that the attackers were named: one without its truth is then an error.
    """
    report: dict[str, Any] = {**_counts(payloads), CANARY: canary}
    for name, attacker in ATTACKERS.items():
        if not run:
            report[name] = not_measured("not_run", GATE_FAILED, *RATES[name])
        elif name not in attackers:
            report[name] = not_measured("not_requested", "not requested", *RATES[name])
        else:
            if explicit:
                require_truth(name, attack)
            model = attack.model
            report[name] = attacker(replace(attack, model=model.fresh() if model else None))
    score, reason = leakage_score(report) if run else (None, GATE_FAILED)
    report["leakage_score"] = score
    report["privacy_score"] = None if score is None else round(100 - score, 1)
    report["score_reason"] = reason
    return report


def _drop_probe(art: ScanArtifacts) -> None:
    """The injected files are not part of the dataset: keep them out of the F1 numbers."""
    art.findings = [
        f for f in art.findings if not any(str(loc.path) in HARNESS_FILES for loc in f.locations)
    ]


@dataclass(frozen=True)
class ModelPlan:
    """Which attacker answers the questions of the model attacks, and how often it is asked."""

    provider: str
    consent: ConsentDecision | None = None
    seeds: tuple[int, ...] = (0,)
    coarse: bool = False
    """The attacker's provider may be sent coarse placeholder labels only."""


def _refuse_attacker(dataset: Dataset, controls: RunControls, name: str) -> None:
    """Refuse a remote attacker unless it was allowed and the code may be shown to one."""
    settings = arm_settings(dataset.root, controls, level=None, provider=name).settings
    if settings.llm.providers[name].kind is ProviderKind.MOCK:
        raise EvaluationError(
            "the mock provider gives canned review verdicts and cannot attack anything",
            code="attacker_cannot_answer",
            hint=f"use --attacker-provider {OFFLINE} for a run without a model",
        )
    if not settings.llm.providers[name].is_remote:
        return
    if not settings.eval.allow_remote_attacker:
        raise PrivacyRefusal(
            f"provider '{name}' is remote and remote attackers are not allowed",
            code="remote_attacker_not_allowed",
            hint="set eval.allow_remote_attacker = true in your user configuration, or attack "
            f"with a local model or --attacker-provider {OFFLINE}",
        )
    public = any(
        spec.public_code and spec.in_repo_path and dataset.root == _shipped(spec.id)
        for spec in DATASETS.values()
    )
    if not (dataset.synthetic or public):
        raise PrivacyRefusal(
            "a remote attacker reads synthetic or registered public code only",
            code="remote_attacker_on_private_code",
            hint="attack private code with a local model",
        )


def _shipped(name: str) -> Path | None:
    try:
        return resolve_dataset(name).root
    except EvaluationError:
        return None


def _plan_model(  # noqa: PLR0917 - the parts of one decision, made in one place
    dataset: Dataset,
    controls: RunControls,
    name: str | None,
    levels: Sequence[str],
    seeds: int,
    chosen: Set[str],
) -> ModelPlan | None:
    """Decide before the first scan who attacks; a refusal comes before anything is sent."""
    asked = [each for each in MODEL_ATTACKERS if each in chosen]
    if name is None or not asked:
        return None
    if seeds < 1:
        raise EvaluationError("an attack needs at least one seed", code="no_attacker_seed")
    several = tuple(range(seeds))
    if name == OFFLINE:
        return ModelPlan(OFFLINE, seeds=several)
    check_provider(dataset, controls, name)
    _refuse_attacker(dataset, controls, name)
    settings = arm_settings(dataset.root, controls, level=None, provider=name).settings
    most = len(asked) * settings.eval.attacker_max_calls
    consents = authorise(
        dataset,
        controls,
        [(name, level) for level in levels],
        note=f"as an attacker: up to {most} requests per level that repeat recorded payloads",
    )
    tier = settings.llm.providers[name].effective_trust_tier
    return ModelPlan(name, consents[name], several, settings.privacy.redact.coarse_for(tier))


@contextmanager
def _attack_tools(
    art: ScanArtifacts, plan: ModelPlan | None
) -> Iterator[tuple[Judge | None, Budgeted | None]]:
    """The judge of names and the attacker of one scan, while its state directory exists."""
    live = art.live
    if live is None:
        yield None, None
        return
    limits = live.settings.eval
    with unlocked(art.passphrase), ExitStack() as stack:
        judge = None
        if not LEVEL_PLANS[PrivacyLevel(art.level)].names_retained and art.payloads:
            opened = importlib.import_module(ORIGINALS).open_name_judge
            judge = stack.enter_context(opened(live.state_dir, live.scan_id, live.settings))
        if plan is None:
            yield judge, None
            return
        attacker: Attacker = (
            OfflineAttacker(keyword_sectors)
            if plan.provider == OFFLINE
            else stack.enter_context(provider_attacker(plan.provider, live, plan.consent))
        )
        yield judge, Budgeted(attacker, limits.attacker_max_calls, limits.attacker_max_tokens)


def _attack_input(
    dataset: Dataset,
    art: ScanArtifacts,
    judge: Judge | None = None,
    model: Budgeted | None = None,
    seeds: tuple[int, ...] = (0,),
) -> AttackInput:
    ours = [p for p in art.payloads if not {path for path, _, _ in p.basis} & HARNESS_FILES]
    return AttackInput(
        level=art.level,
        payloads=distinct([p for p in ours if not p.blocked]),
        facts=art.facts,
        settings=art.settings or Settings(),
        sector=dataset.sector,
        excluded=HARNESS_FILES,
        sources=art.sources,
        domain=dataset.domain,
        judge=judge,
        root=dataset.root,
        model=model,
        seeds=seeds,
    )


def _inject(held: HeldOut) -> dict[str, str]:
    return {CANARY_FILE: CANARY_SOURCE, **held.files}


def _canary(dataset: Dataset, art: ScanArtifacts, held: HeldOut) -> dict[str, Any]:
    # Every prepared payload, a blocked one included: stricter than what the provider saw.
    found = CanaryCheck(
        [*dataset.canaries, *CANARIES], level=art.level, held_out=held.canaries
    ).run(art.payloads, code=art.code())
    found["probe_payloads"] = sum(
        1 for p in art.payloads if any(path in HARNESS_FILES for path, _, _ in p.basis)
    )
    return found


def _frontier(levels: Mapping[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "level": level,
            "privacy_score": entry["privacy_score"],
            "leakage_score": entry["leakage_score"],
            "score_reason": entry["score_reason"],
            "f1": entry["detection_f1"],
        }
        for level, entry in levels.items()
    ]


def _dataset_results(
    dataset: Dataset,
    *,
    levels: Sequence[str],
    attackers: frozenset[str],
    provider: str,
    ablations: bool,
    dictionary: Dictionary,
    held: HeldOut,
    controls: RunControls,
    plan: ModelPlan | None,
    explicit: bool,
    say: Callable[[str], None],
) -> dict[str, Any]:
    # With the held-out values: the supplied arm lists their terms as well, the blind arm none.
    dataset = replace(dataset, canaries=[*dataset.canaries, *held.canaries])
    # Decided before the first scan: a setting a policy locks must not end the run half-way.
    base = "L3" if "L3" in levels else levels[-1]
    refused: dict[str, str | None] = {}
    if ablations:
        check_provider(dataset, controls, provider)
        refused = {
            name: variant_refusal(
                dataset, controls, level=base, provider=provider, extra=ABLATIONS[name]
            )
            for name in ABLATIONS
        }
    allowed = sum(reason is None for reason in refused.values())
    consents = authorise(
        dataset,
        controls,
        [(provider, level) for level in levels],
        note=f"{allowed} more scans at {base} vary one setting each" if allowed else "",
    )
    consent = consents[provider]
    inject = _inject(held)
    scans: dict[str, ScanArtifacts] = {}
    gates: dict[str, dict[str, Any]] = {}
    per_level: dict[str, Any] = {}
    # The state of every scan is kept until all gates are known: an attack reads its vault and
    # ledger, and none may run after a leak.
    with tempfile.TemporaryDirectory(prefix="kavach-eval-") as room:
        for level in levels:
            say(f"level {level}")
            place = Path(room) / level
            place.mkdir(exist_ok=True)
            art = scan_dataset(
                dataset,
                level=level,
                provider=provider,
                inject=inject,
                controls=controls,
                consent=consent,
                dictionary=dictionary,
                work_dir=place,
                # An attacker model is shown what its provider would have been sent.
                extra=ABLATIONS["coarse-labels"] if plan is not None and plan.coarse else None,
            )
            _drop_probe(art)
            scans[level], gates[level] = art, _canary(dataset, art, held)
            if consent is not None and not gates[level]["passed"]:
                break  # the provider is remote: nothing more is sent after a leak
        passed = all(gate["passed"] for gate in gates.values())
        for level, art in scans.items():
            if passed and plan is not None:
                say(f"attack {level} with {plan.provider}")
            with _attack_tools(art, plan if passed else None) as (judge, model):
                seeds = plan.seeds if plan else (0,)
                entry = attack_level(
                    _attack_input(dataset, art, judge, model, seeds),
                    art.payloads,
                    gates[level],
                    attackers=attackers,
                    run=passed,
                    explicit=explicit,
                )
            overall = evaluate_arm(dataset, art, arm=f"{provider}@{level}").overall
            entry["exposure"] = exposure(art.payloads, art.disclosed)
            entry["detection_f1"], entry["detection_recall"] = overall["f1"], overall["recall"]
            entry["payloads_missing"] = art.missing
            per_level[level] = entry
    rows: list[dict[str, Any]] = []
    if passed:
        for name, reason in refused.items():
            if reason is not None:
                rows.append(_not_run(name, base, reason))
                continue
            row = _ablation(
                dataset, name, base, provider, attackers, dictionary, held, controls, consent, say
            )
            rows.append(row)
            if not row["canary_passed"]:
                break  # the gate stops the run here as it does at a level
    complete = all(art.payloads and not art.missing for art in scans.values())
    leaked = not passed or any(row["canary_passed"] is False for row in rows)
    return {
        "dataset": {
            "name": dataset.name,
            "synthetic": dataset.synthetic,
            "sector": dataset.sector,
            "canaries": len(dataset.canaries) + len(CANARIES),
            "held_out": len(held.canaries),
        },
        "scan": None,
        "provider": provider,
        "levels": per_level,
        "levels_not_run": [level for level in levels if level not in scans],
        "ablations": rows,
        # Not a pass when a level prepared no payload or lost a text: it was not checked.
        "zero_leak": False if leaked else (True if complete else None),
    }


def _not_run(name: str, level: str, reason: str) -> dict[str, Any]:
    """The row of an ablation that may not run here."""
    figures = (
        "leakage_score",
        "canary_passed",
        "identifier_subword_rate",
        "coverage",
        "linkability",
        "largest_component_share",
        "sector_guess",
        "sector_evidence",
        "characters",
        "f1",
    )
    return {
        "ablation": name,
        "level": level,
        "skipped_reason": reason,
        "seq": [],
        **dict.fromkeys(figures),
    }


def _ablation(  # noqa: PLR0917 - one row of a table, called from one place
    dataset: Dataset,
    name: str,
    level: str,
    provider: str,
    attackers: frozenset[str],
    dictionary: Dictionary,
    held: HeldOut,
    controls: RunControls,
    consent: ConsentDecision | None,
    say: Callable[[str], None],
) -> dict[str, Any]:
    say(f"ablation {name}")
    with tempfile.TemporaryDirectory(prefix="kavach-eval-") as room:
        art = scan_dataset(
            dataset,
            level=level,
            provider=provider,
            inject=_inject(held),
            extra=ABLATIONS[name],
            controls=controls,
            consent=consent,
            dictionary=dictionary,
            work_dir=Path(room),
        )
        _drop_probe(art)
        gate = _canary(dataset, art, held)
        with _attack_tools(art, None) as (judge, _):
            entry = attack_level(
                _attack_input(dataset, art, judge),
                art.payloads,
                gate,
                # What the row shows; a model attack is run at the levels only.
                attackers=attackers & frozenset(SCORED),
                run=gate["passed"],
            )
    graph = entry["stitching"].get("graph") or {}
    return {
        "ablation": name,
        "level": level,
        "skipped_reason": None,
        "leakage_score": entry["leakage_score"],
        "canary_passed": gate["passed"],
        "seq": gate["seq"],
        "identifier_subword_rate": entry["identifier"]["subword_rate"],
        "coverage": entry["stitching"]["coverage"],
        "linkability": entry["stitching"]["linkability"],
        "largest_component_share": graph.get("largest_component_share"),
        "sector_guess": entry["inference"].get("guess"),
        "sector_evidence": entry["inference"].get("evidence_share"),
        "characters": entry["characters"],
        "f1": evaluate_arm(dataset, art, arm=name).overall["f1"],
    }


def _find_scan(layout: StateLayout, requested: str, target: Path, project_root: Path) -> str:
    """The id of a stored scan; ``latest`` is the newest finished one that read ``target``.

    The same rule as ``codekavach findings`` and ``report``: the scan of a directory beside
    ``target`` is not a scan of ``target``, and one that is still running has not sent everything.
    """
    found: str | None = requested
    if requested == LATEST:
        scan = open_scan_lookup(layout.root).latest(
            project_root, subdirectory_of(target, project_root)
        )
        found = None if scan is None else str(scan.id)
    if found is None or found not in list_scan_ids(layout):
        raise EvaluationError(
            "no stored scan matches --scan",
            code="scan_not_found",
            hint="run codekavach scan first, or evaluate a labelled dataset with --dataset",
        )
    return found


def _stored_results(
    scan: str, target: Path, *, attackers: frozenset[str], controls: RunControls
) -> dict[str, Any]:
    loaded = project_settings(target, controls)
    layout = StateLayout(resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir))
    scan_id = _find_scan(layout, scan, target, loaded.project_root)
    try:
        corpus = PayloadCorpus.from_ledger(layout, scan_id=scan_id, settings=loaded.settings)
        payloads = list(corpus)
        facts = ScanFacts.from_store(layout, scan_id)
        disclosed = Disclosed.from_store(
            layout, scan_id, next((p.provider for p in payloads), None)
        )
    except (ArtefactError, LedgerError) as error:
        raise EvaluationError(
            "the records of this scan cannot be read",
            code="scan_unreadable",
            hint="codekavach privacy ledger verify checks the ledger of the project",
        ) from error
    gates = recheck(payloads, state_dir=layout.root, scan_id=scan_id, settings=loaded.settings)
    passed = all(gate["passed"] for gate in gates.values())
    complete = bool(payloads) and not corpus.missing
    per_level: dict[str, Any] = {}
    for level, gate in sorted(gates.items()):
        here = [p for p in payloads if p.level == level]
        attack = AttackInput(
            level=level,
            payloads=distinct([p for p in here if not p.blocked]),
            facts=facts,
            settings=loaded.settings,
        )
        entry = attack_level(attack, here, gate, attackers=attackers, run=passed)
        if passed and "inference" in attackers:
            entry["inference"] = not_measured("not_applicable", NO_LABELS, *RATES["inference"])
            entry["leakage_score"], entry["score_reason"] = leakage_score(entry)
        entry["exposure"] = exposure(here, disclosed)
        entry["detection_f1"] = entry["detection_recall"] = None
        per_level[level] = entry
    return {
        "dataset": None,
        "scan": {
            "id": scan_id,
            "payloads": len(payloads),
            "payloads_missing": corpus.missing,
        },
        "provider": ", ".join(sorted({p.provider for p in payloads})) or None,
        "levels": per_level,
        "levels_not_run": [],
        "ablations": [],
        # Not a pass when there was nothing to check, or when a text is no longer stored.
        "zero_leak": passed if complete or not passed else None,
    }


def run_leakage(
    scan: str | None = None,
    dataset: str | None = None,
    levels: Sequence[str] = (),
    attackers: Sequence[str] = (),
    out: str | None = None,
    *,
    target: str | Path = ".",
    provider: str | None = None,
    ablations: bool = True,
    dictionary: str = "none",
    seed: int | None = None,
    attacker_provider: str | None = None,
    attacker_seeds: int = ATTACKER_SEEDS,
    controls: RunControls | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Attack the payloads of a stored ``scan`` or of ``dataset`` and write the results directory.

    ``scan`` is a scan id or ``latest``, looked up in the state directory of ``target``. A dataset
    is scanned at each of ``levels`` with ``provider``. ``dictionary`` is the arm: ``none`` (blind)
    or ``supplied``. ``seed`` makes the held-out values; without one it is drawn and recorded.
    ``attacker_provider`` answers the model attacks: a provider id or ``offline``.

    Raises:
        EvaluationError: not exactly one of ``scan`` and ``dataset``, an unknown attacker, an
            unknown scan, or levels asked for a scan that was made at its own.
        PrivacyRefusal: a remote provider that may not be used.
    """
    controls = controls or RunControls()
    if scan is not None and dataset is not None:
        raise EvaluationError(
            "give a stored scan or a dataset, not both", code="scan_dataset_conflict"
        )
    if scan is None and dataset is None:
        raise EvaluationError(
            "give a stored scan or a dataset",
            code="nothing_to_evaluate",
            hint="pass --scan or --dataset",
        )
    arm: Dictionary = "none"
    if dictionary not in DICTIONARIES:
        raise EvaluationError(
            f"unknown dictionary: {dictionary}",
            code="unknown_dictionary",
            hint=f"one of {', '.join(DICTIONARIES)}",
        )
    if dictionary == "supplied":
        arm = "supplied"
    chosen = check_attackers(attackers)
    named = set(attackers) & set(MODEL_ATTACKERS)
    if named and (attacker_provider is None or scan is not None):
        raise EvaluationError(
            f"{', '.join(sorted(named))} needs a dataset and an attacker",
            code="attacker_provider_required",
            hint=f"pass --dataset and --attacker-provider ID, or {OFFLINE} for a baseline "
            "without a model",
        )
    if attacker_provider is not None and (scan is not None or not chosen & set(MODEL_ATTACKERS)):
        raise EvaluationError(
            "an attacker was named and no model attack is to be run",
            code="attacker_provider_unused",
            hint=f"leave --attacker out, or name one of {', '.join(MODEL_ATTACKERS)}; a stored "
            "scan is not attacked by a model",
        )
    options: list[tuple[str, str | None]] = []
    if scan is not None:
        if levels:
            raise EvaluationError(
                "--level applies to a dataset; a stored scan has the level it was made at",
                code="level_with_scan",
            )
        used_arm = "configured"
        found = _stored_results(scan, Path(target), attackers=chosen, controls=controls)
        options.append(("--scan", found["scan"]["id"]))
        block = provenance("")
    else:
        ds = resolve_dataset(str(dataset))
        used = provider or controls.provider or "mock"
        picked = levels_for(ds, controls, used, levels)
        used_seed = secrets.randbelow(SEED_RANGE) if seed is None else seed
        used_arm = arm
        plan = _plan_model(ds, controls, attacker_provider, picked, attacker_seeds, chosen)
        found = _dataset_results(
            ds,
            levels=picked,
            attackers=chosen,
            provider=used,
            ablations=ablations,
            dictionary=arm,
            held=held_out(used_seed),
            controls=controls,
            plan=plan,
            explicit=bool(attackers),
            say=progress or (lambda _m: None),
        )
        options += [("--dataset", str(dataset)), ("--provider", used)]
        options += [("--level", level) for level in picked]
        options += [("--dictionary", arm), ("--seed", str(used_seed))]
        seeds: dict[str, Any] = {"scan_salt": "fixed evaluation salt", "held_out": used_seed}
        if plan is not None:
            options += [("--attacker-provider", plan.provider)]
            options += [("--attacker-seeds", str(len(plan.seeds)))]
            seeds["attacker"] = list(plan.seeds)
        block = provenance("", dataset=ds, seeds=seeds)
    options += [("--attacker", name) for name in attackers]
    if scan is None and not ablations:
        options.append(("--no-ablations", ""))
    block["command"] = command_line("leakage", options)
    results: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": "leakage",
        "adversary": ADVERSARY,
        "arm": {"dictionary": used_arm, "label": ARM_LABELS[used_arm]},
        "score_weights": {f"{name}.{rate}": w for (name, rate), w in WEIGHTS.items()},
        "provenance": block,
        **found,
        "frontier": _frontier(found["levels"]),
        "note": "No payload text, client name or planted value is stored in this file.",
    }
    if out:
        results["files"] = write_leakage_outputs(results, Path(out).expanduser())
    return results


def subject(results: Mapping[str, Any]) -> str:
    """What was evaluated: the name of the dataset, or the scan."""
    scan = results["scan"]
    return f"scan {scan['id']}" if scan else str(results["dataset"]["name"])


def write_leakage_outputs(results: dict[str, Any], directory: Path) -> list[str]:
    """Write ``results.json``, ``summary.md`` and, when a level has a score, ``frontier.svg``."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "results.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (directory / "summary.md").write_text(leakage_markdown(results), encoding="utf-8")
    files = ["results.json", "summary.md"]
    chart = directory / "frontier.svg"
    points = [
        f for f in results["frontier"] if f["privacy_score"] is not None and f["f1"] is not None
    ]
    if not points:
        chart.unlink(missing_ok=True)  # one of an earlier run would not belong to these results
        return files
    chart.write_text(
        bar_chart_svg(
            f"Privacy-utility frontier on {subject(results)}",
            [f["level"] for f in points],
            {
                "privacy score / 100": [f["privacy_score"] / 100 for f in points],
                "detection F1": [f["f1"] for f in points],
            },
        ),
        encoding="utf-8",
    )
    return [*files, "frontier.svg"]


def _rate(value: float | None) -> str:
    return "not measured" if value is None else f"{value:.2f}"


def _score(value: float | None) -> str:
    return "not measured" if value is None else f"{value:.1f}"


def gate_note(results: Mapping[str, Any]) -> str | None:
    """What the verdict of the gate alone does not say, or ``None``."""
    if results["levels_not_run"]:
        skipped = ", ".join(results["levels_not_run"])
        return f"The provider is remote, so after the failure nothing was sent for {skipped}."
    stopped = [row for row in results["ablations"] if row["canary_passed"] is False]
    if stopped:
        seqs = ", ".join(map(str, stopped[0]["seq"]))
        return (
            f"It failed in the ablation {stopped[0]['ablation']} (ledger entries {seqs}); the "
            "ablations after it were not run."
        )
    if results["zero_leak"] is not None:
        if results["scan"] and not any(
            entry[CANARY]["by_category"].get("term", {}).get("checked")
            for entry in results["levels"].values()
        ):
            return (
                "This project lists no business term, so none was searched for: the verdict says "
                "nothing about them. codekavach privacy terms suggest proposes terms to list."
            )
        return None
    return _unchecked(results)


def _unchecked(results: Mapping[str, Any]) -> str:
    """Why the gate is incomplete."""
    missing = (results["scan"] or {}).get("payloads_missing") or sum(
        entry.get("payloads_missing", 0) for entry in results["levels"].values()
    )
    if missing:
        return f"The ledger no longer holds the text of {missing} payloads; they were not checked."
    empty = [level for level, e in results["levels"].items() if not e["payloads_prepared"]]
    if len(empty) < len(results["levels"]):
        return f"No payload was recorded at {', '.join(empty)}, so nothing was checked there."
    return "No payload was recorded, so there was nothing to check."


def _gate_lines(results: Mapping[str, Any]) -> list[str]:
    verdict = {True: "PASSED", False: "FAILED", None: "INCOMPLETE"}
    lines = [
        "Zero-leak gate (secrets, personal data and business terms at every level, "
        f"identifiers from L2 up): **{verdict[results['zero_leak']]}**.",
    ]
    failed = [(lv, e[CANARY]) for lv, e in results["levels"].items() if not e[CANARY]["passed"]]
    if (note := gate_note(results)) is not None:
        lines += ["", note]
    if not failed:
        return lines
    lines += [
        "",
        "Values that must never leave were found in payloads. No attack was run and no score is "
        "given. The table names what was found by category, never by value; the numbers are the "
        "`seq` of the requests in the egress ledger.",
        "",
        "| Level | Category | Found | Occurrences | Ledger seq |",
        "| --- | --- | --- | ---: | --- |",
    ]
    lines += [
        f"| {level} | {hit['category']} | {hit['label']} | {hit['occurrences']} | "
        f"{', '.join(map(str, hit['seq']))} |"
        for level, gate in failed
        for hit in gate["found"]
    ]
    return lines


def _rate_lines(results: Mapping[str, Any]) -> list[str]:
    """How many of the planted values got out, by level and category."""
    rows = {lv: e[CANARY]["rates"] for lv, e in results["levels"].items() if e[CANARY]["rates"]}
    if not rows:
        return []
    lines = [
        "",
        "Planted values that got out, of those in the code the payloads were made from "
        "(95% interval; for no leak, the highest rate that the count still allows):",
        "",
        *_rate_table(rows),
    ]
    if "L1" in rows:
        lines += ["", "L1 keeps names by definition, so a name at L1 is counted and does not fail."]
    held = {lv: h for lv, e in results["levels"].items() if (h := e[CANARY].get("held_out"))}
    if held:
        lines += ["", f"{HELD_OUT_NOTE}:", "", *_rate_table(held)]
    return lines


def _rate_table(rows: Mapping[str, Mapping[str, Any]]) -> list[str]:
    names = [name for name in CATEGORY_NAMES if any(name in rates for rates in rows.values())]
    lines = [
        f"| Level | {' | '.join(CATEGORY_NAMES[name] for name in names)} |",
        "| --- |" + " --- |" * len(names),
    ]
    for level, rates in rows.items():
        cells = [rate_text(rates[name]) if name in rates else "none planted" for name in names]
        lines.append(f"| {level} | {' | '.join(cells)} |")
    return lines


def _figure(value: float | None, block: Mapping[str, Any], name: str = "") -> str:
    if value is None:
        return "not measured"
    ci = block.get(f"{name}_ci95")
    return f"{100 * value:.1f}%" + (f" ({100 * ci[0]:.1f}% to {100 * ci[1]:.1f}%)" if ci else "")


def _unanswered(run: Mapping[str, Any]) -> str:
    """Why some questions of a model attack have no answer."""
    reasons = [f"{count} without an answer ({why})" for why, count in run["without_answer"].items()]
    if run["not_asked"]:
        reasons.insert(0, f"the budget ran out with {run['not_asked']} questions unasked")
    return ", ".join(reasons)


def attack_notes(entry: Mapping[str, Any]) -> list[str]:
    """What the figures of the model attacks at one level leave out; empty without an attacker."""
    if not any("run" in entry[name] for name in MODEL_ATTACKERS):
        return []
    return [
        f"{name}: {entry[name]['reason']}."
        if entry[name].get("reason")
        else f"{name}: {_unanswered(entry[name]['run'])}, so the figures are a lower bound."
        for name in MODEL_ATTACKERS
        if entry[name].get("reason") or entry[name].get("lower_bound")
    ]


def _attack_lines(levels: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The attacks beside the score: re-identification, the call graph and those of a model."""
    lines: list[str] = []
    graphs = {lv: g for lv, e in levels.items() if (g := e["stitching"].get("graph"))}
    if graphs:
        lines += [
            "",
            "## Call graph and files rebuilt from the payloads",
            "",
            "| Level | Calls right of said | Calls found of all | File pairs right of said | "
            "File pairs found of all | Largest piece of the project |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
        lines += [
            f"| {level} | "
            + " | ".join(
                f"{g[part]['right']} of {g[part][whole]}"
                for part in ("call_edges", "file_groups")
                for whole in ("said", "true")
            )
            + f" | {100 * g['largest_component_share']:.1f}% of the functions |"
            for level, g in graphs.items()
        ]
    found = {
        lv: e["reidentification"]
        for lv, e in levels.items()
        if e["reidentification"]["status"] == "measured"
    }
    if found:
        lines += [
            "",
            "## Recognising the project",
            "",
            f"Among {next(iter(found.values()))['projects']} projects "
            f"({next(iter(found.values()))['corpus']}), from one payload, by a reader who has the "
            "code of all of them.",
            "",
            "| Level | First | Among the first ten | Median rank | Smallest k |",
            "| --- | --- | --- | ---: | ---: |",
        ]
        lines += [
            f"| {level} | {rate_text(r['top1'])} | {rate_text(r['top10'])} | "
            f"{r['median_rank']:g} | {r['smallest_k']} |"
            for level, r in found.items()
        ]
    ran = {lv: e for lv, e in levels.items() if any("run" in e[name] for name in MODEL_ATTACKERS)}
    if not ran:
        return lines
    runs = [e[name]["run"] for e in ran.values() for name in MODEL_ATTACKERS if "run" in e[name]]
    lines += [
        "",
        "## Attacks by a model",
        "",
        f"Attacker `{runs[0]['provider']}`, model `{runs[0]['model']}`, "
        f"{len(runs[0]['seeds'])} seeds."
        + (
            " **This attacker is a baseline and not a model.** Its figures say what a reader "
            "guesses without thinking, not what a language model recovers."
            if runs[0]["provider"] == OFFLINE
            else ""
        ),
        "",
        "| Level | Names recovered (95% interval) | Blind guess | Advantage | Words F1 | "
        "Character error | Sector first | Objects named | Rewrite n-gram | As sent |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for level, entry in ran.items():
        names, domain, code = (entry[name] for name in MODEL_ATTACKERS)
        lines.append(
            f"| {level} | {_figure(names['exact'], names, 'exact')} | "
            f"{_rate((names.get('floor') or {}).get('exact'))} | "
            f"{_rate(names.get('one_guess_advantage'))} | {_rate(names['subtoken_f1'])} | "
            f"{_rate(names.get('character_error_rate'))} | {_rate(domain['sector_top1'])} | "
            f"{_rate(domain['entities_recall'])} | {_rate(code['ngram'])} | "
            f"{_rate((code.get('as_sent') or {}).get('ngram'))} |"
        )
    notes = [f"* {level}, {note}" for level, entry in ran.items() for note in attack_notes(entry)]
    return [*lines, *(["", *notes] if notes else [])]


def leakage_markdown(results: Mapping[str, Any]) -> str:
    """``summary.md``: the same figures as ``results.json``, as tables."""
    lines = [
        f"# Leakage evaluation: {subject(results)}",
        "",
        provenance_line(results["provenance"]),
        "",
        f"Provider `{results['provider'] or 'none'}`. Adversary: {results['adversary']}.",
        "",
        f"Arm: **{results['arm']['label']}**.",
        "",
        *_gate_lines(results),
        *_rate_lines(results),
        "",
        "| Level | Sent | Distinct | Canary hits | Identifier recovery | Sector evidence | "
        "Coverage | Linkability | Privacy score | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    lines += [
        f"| {level} | {e['payloads_sent']} | {e['payloads_distinct']} | "
        f"{e[CANARY]['hard_occurrences']} | {_rate(e['identifier']['subword_rate'])} | "
        f"{_rate(e['inference']['evidence_share'])} | {_rate(e['stitching']['coverage'])} | "
        f"{_rate(e['stitching']['linkability'])} | {_score(e['privacy_score'])} | "
        f"{_rate(e['detection_f1'])} |"
        for level, e in results["levels"].items()
    ]
    reasons = [
        f"* {level}: {entry['score_reason']}."
        for level, entry in results["levels"].items()
        if entry["score_reason"]
    ]
    if reasons:
        lines += ["", "No score, and why:", "", *reasons]
    lines += _attack_lines(results["levels"])
    lines += exposure_lines(results["levels"])
    if results["ablations"]:
        lines += [
            "",
            "## Ablations",
            "",
            "| Variant | Level | Leakage | Canary gate | Identifier recovery | Coverage | "
            "Linkability | Sector guess | Sector words | Characters | F1 |",
            "| --- | --- | ---: | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |",
        ]
        lines += [
            f"| {a['ablation']} | {a['level']} | {_score(a['leakage_score'])} | "
            f"{'pass' if a['canary_passed'] else 'FAIL'} | {_rate(a['identifier_subword_rate'])} | "
            f"{_rate(a['coverage'])} | {_rate(a['linkability'])} | "
            f"{a['sector_guess'] or 'not measured'} | {_rate(a['sector_evidence'])} | "
            f"{a['characters']} | "
            f"{_rate(a['f1'])} |"
            for a in results["ablations"]
            if a["skipped_reason"] is None
        ]
        skipped = [a for a in results["ablations"] if a["skipped_reason"] is not None]
        if skipped:
            lines += ["", "Not run, and why:", ""]
            lines += [f"* {a['ablation']}: {a['skipped_reason']}." for a in skipped]
    return "\n".join([*lines, "", str(results["note"]), ""])


def run_leakage_eval(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Entry point of ``codekavach eval leakage``: run, write, return the compact summary."""
    results = run_leakage(*args, **kwargs)
    scan = results["scan"]
    return {
        "dataset": results["dataset"]["name"] if results["dataset"] else None,
        "scan": scan["id"] if scan else None,
        "arm": results["arm"]["label"],
        "payloads": sum(e["payloads_prepared"] for e in results["levels"].values()),
        "zero_leak": results["zero_leak"],
        "gate_note": gate_note(results),
        "levels": [
            {
                "level": level,
                "sent": entry["payloads_sent"],
                "canary_hits": entry[CANARY]["hard_occurrences"],
                "seq": entry[CANARY]["seq"],
                "leaked": {
                    name: rate_text(rate) for name, rate in (entry[CANARY]["rates"] or {}).items()
                },
                "leaked_held_out": {
                    name: rate_text(rate)
                    for name, rate in (entry[CANARY]["held_out"] or {}).items()
                },
                "identifier_recovery": entry["identifier"]["subword_rate"],
                "sector_evidence": entry["inference"]["evidence_share"],
                "coverage": entry["stitching"]["coverage"],
                "linkability": entry["stitching"]["linkability"],
                "privacy_score": entry["privacy_score"],
                "attacks": {
                    name: {rate: entry[name].get(rate) for rate in RATES[name]}
                    for name in ATTACKERS
                    if name not in SCORED and entry[name]["status"] == "measured"
                },
                "attack_notes": attack_notes(entry),
                "exposure": {
                    unit: figure["share"]
                    for unit, figure in (entry["exposure"]["shares"] or {}).items()
                },
                "tokens_sent": entry["exposure"]["tokens_sent"],
                "tokens_per_finding": entry["exposure"]["tokens_per_finding"],
                "f1": entry["detection_f1"],
                "note": entry["score_reason"],
            }
            for level, entry in results["levels"].items()
        ],
        "ablations": [
            {
                k: a[k]
                for k in (
                    "ablation",
                    "leakage_score",
                    "canary_passed",
                    "f1",
                    "seq",
                    "skipped_reason",
                )
            }
            for a in results["ablations"]
        ],
        "files": results.get("files", []),
    }
