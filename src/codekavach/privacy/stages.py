"""``PrivacyPrepareStage``: from candidates to sanitised payloads (E13-02).

Owning epic: E13. MVP; extended by E25, which adds the context rounds and the L4 abstract facts.

For every candidate the stage runs, in this order:

1. the policy: a path covered by ``never_send`` (or a level of L0) produces no payload at all;
2. the slice (``StrategySelector``; by default the enclosing function) under
   ``privacy.slice.max_tokens``;
3. detection and redaction of secrets, personal data and domain terms;
4. pseudonymisation and the structural checks of the engine, with one generator for the whole scan
   so that a name keeps its token in every payload;
5. the mapping batch goes to the vault, then the payload carries its prompt facts.

**L4 (E27-02).** A candidate resolved to L4 still gets its local slice (for the restore stage,
``privacy inspect`` and the report), but nothing of it is sent: steps 3 to 5 are replaced by the
fact extractor of ``codekavach.privacy.ir``, whose closed-vocabulary bundle and one question become
the payload text. No mapping is written to the vault and nothing is recorded as disclosed, because
no code line leaves. The raw index of where each fact came from is published under
``privacy.facts`` for the restore stage. A bundle that cannot be proven closed fails the candidate
with ``privacy_validation_failed``; it is never downgraded to L3.

**Fail closed (invariant I4).** Any failure in steps 2 to 5 is recorded with ``fail_item`` against
that candidate and no payload is published for it; the others go on. A payload is appended to the
output only after every step succeeded, so a fault can never leave a half-redacted text in
``payloads.sanitised``. Error codes name the step and nothing else: exception text is dropped
because it may quote the code that is being protected.

**Review order and quick review.** The payloads are published most severe first (engine severity,
then the CWE family, then engine confidence, then the fingerprint), so the model's verdicts on
critical and high findings arrive first, and each queued candidate is announced with an
``item.queued`` event. With a review limit (``llm.review_limit``, or the provider's
``options.review_limit``) only the N most severe candidates that policy lets leave are prepared at
all; the rest keep their deterministic evidence and are recorded with ``llm_review_limit``, which
the report lists as not reviewed by the model. A candidate with no code slice (a secret, a
dependency, a configuration finding) is recorded as ``privacy_slice_failed`` at any limit, so the
limit counts only what it actually held back. ``llm.review_only`` (finding fingerprints) restricts
the scan's review to those candidates, for the on-demand review of one finding. Neither changes what
one payload contains: every candidate's slice is still prepared, guarded and sent on its own.

The original slices are published under ``slices`` (raw code, never readable by an LLM stage) so
that the restore stage and ``privacy inspect`` can show them beside the payloads.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Final

from codekavach.analysis.rules.errors import RuleLoadError
from codekavach.analysis.rules.loader import (
    PACK_FILE,
    default_rules_root,
    licence_directories,
    load_pack,
)
from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, RawCode
from codekavach.core.models.disclosure import DisclosureRows, PayloadStub
from codekavach.core.models.enums import CandidateKind, Confidence, PrivacyLevel, Severity
from codekavach.core.models.payload import (
    MAX_STUB_SUMMARIES,
    MAX_SUMMARY_LENGTH,
    PayloadFacts,
    SanitisedPayload,
)
from codekavach.core.models.slice import CodeSlice
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import ConsentDecision, RunContext
from codekavach.core.pipeline.events import ItemQueued
from codekavach.core.pipeline.items import (
    ITEM_EXCEPTION,
    PRIVACY_PSEUDONYMISE_FAILED,
    PRIVACY_REDACTION_FAILED,
    PRIVACY_VALIDATION_FAILED,
    guard_item,
)
from codekavach.core.pipeline.stage import StageCategory
from codekavach.ingest.models import SourceFile
from codekavach.parsing.callgraph import CallGraph
from codekavach.parsing.symbols import SymbolsArtefact
from codekavach.privacy.detect.pii.builtin import pii_detectors
from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.detect.secrets.builtin import register_secret_detectors
from codekavach.privacy.detect.terms import register_term_detector
from codekavach.privacy.egress.aggregation import (
    ACCOUNT_FILE,
    AggregationBudget,
    Denominators,
    ExposureAccount,
    key_from_salt,
)
from codekavach.privacy.egress.session import EgressSession
from codekavach.privacy.errors import PseudonymError, RedactionError
from codekavach.privacy.ir.extract import FactExtractor
from codekavach.privacy.ir.payload import FactRecord, build_l4_payload
from codekavach.privacy.ir.schema import AbstractionError
from codekavach.privacy.levels import UNIT_BUDGET_FACTOR, level_available, plan_for
from codekavach.privacy.policy.decision import PolicyDecision
from codekavach.privacy.policy.engine import PolicyEngine
from codekavach.privacy.policy.records import PolicyDecisionRow, WithheldCode
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.linkage import (
    SALT_MODES,
    LinkMode,
    measure_linkability,
    request_nonce,
    requires_fresh_mappings,
    salt_for,
)
from codekavach.privacy.pseudonymise.perturb import enabled_perturbations
from codekavach.privacy.pseudonymise.policy import LiteralPolicy
from codekavach.privacy.redact.numbering import PlaceholderNumbering
from codekavach.privacy.redact.redactor import Redactor
from codekavach.privacy.slicing.base import SlicingError
from codekavach.privacy.slicing.budget import SliceBudget
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.metrics import ScanDisclosure, function_keys
from codekavach.privacy.slicing.select import StrategySelector
from codekavach.privacy.slicing.stubs import is_valid_summary
from codekavach.privacy.vault.errors import VaultError
from codekavach.privacy.vault.keys import KeySource
from codekavach.privacy.vault.lifecycle import apply_retention
from codekavach.privacy.vault.salt import vault_path
from codekavach.privacy.vault.store import Vault

_log = get_logger("codekavach.privacy.stages")

SLICE_FAILED: Final = "privacy_slice_failed"
BUDGET_EXCEEDED: Final = "privacy_aggregation_budget"
VAULT_FAILED: Final = "privacy_vault_failed"
REVIEW_LIMIT: Final = "llm_review_limit"
# CWE families in review priority when engines agree on severity: code and command execution,
# injection and deserialisation first, then credentials, access control, crypto and the rest.
_CWE_PRIORITY: Final = (
    (94, 95, 78, 77, 502, 917, 1336),
    (89, 90, 643, 943, 611, 918, 22, 23, 36, 73),
    (798, 259, 321, 522, 287, 306, 862, 863, 639, 284, 285, 269),
    (327, 328, 330, 338, 326, 916, 295, 297, 319),
    (79, 352, 601, 1021, 434, 400, 770, 209, 532, 200),
)
_RULE_UNSAFE: Final = frozenset(
    chr(code) for code in range(128) if not (chr(code).isalnum() or chr(code) in "_.:/-")
)
_COMMENT_MARKS: Final = ("#", "//", "--")
# The rule ids of these engines are built from CodeKavach's own vocabulary.
_OWN_ENGINES: Final = frozenset(
    {
        "codekavach.rules",
        "codekavach-taint",
        "codekavach-sca",
        "codekavach-secrets",
        "codekavach-iac",
    }
)
# The engine of rule packs: shipped packs and a project's own packs (``engines.rule_paths``).
_RULES_ENGINE: Final = "codekavach-rules"
# Rule ids a third-party engine numbers itself, so no client word can be one of them.
_ENGINE_RULE_IDS: Final = {
    "bandit": re.compile(r"B\d{3}"),
    "gosec": re.compile(r"G\d{3}"),
    "devskim": re.compile(r"DS\d{6}"),
    "eslint-security": re.compile(r"security/detect(?:-[a-z]+)+"),
}
CUSTOM_RULE: Final = "custom-rule"
_SINK_CLAUSE: Final = "calls sink family: "


class _FailedError(Exception):
    """One candidate failed at a step; ``code`` is the item error code and the only message."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class _Outcome:
    payload: SanitisedPayload
    slice_: CodeSlice
    record: FactRecord | None = None  # set at L4 only


def _cwe_rank(cwes: tuple[int, ...]) -> int:
    for position, family in enumerate(_CWE_PRIORITY):
        if any(int(number) in family for number in cwes):
            return position
    return len(_CWE_PRIORITY)


def review_rank(candidate: Candidate) -> tuple[int, int, int, str]:
    """Sort key of the review order: severity, CWE family, engine confidence, then fingerprint.

    The fingerprint ends every tie, so the order does not depend on the order in which engines
    reported (file order, which the repository controls): flooding a repository with look-alike
    candidates cannot push one particular finding past ``llm.review_limit`` (E24-01).
    """
    severity = candidate.engine_severity
    confidence = candidate.engine_confidence
    return (
        -(severity.rank if severity is not None else Severity.MEDIUM.rank),
        _cwe_rank(tuple(int(c) for c in candidate.cwe)),
        -(confidence.rank if confidence is not None else Confidence.MEDIUM.rank),
        candidate.fingerprint,
    )


def stub_of(payload: SanitisedPayload) -> PayloadStub:
    """``payload`` without its text, for the artefact store."""
    return PayloadStub(
        id=payload.id,
        candidate_id=payload.candidate_id,
        slice_id=payload.slice_id,
        level=payload.level,
        pseudonym_count=payload.pseudonym_count,
        line_map=payload.line_map,
        payload_hash=payload.payload_hash,
        facts=payload.facts,
    )


@cache
def _bundled_rule_ids() -> frozenset[str]:
    """The ids of the rules in the packs CodeKavach ships; empty when none can be read."""
    root = default_rules_root()
    if root is None:
        return frozenset()
    found: set[str] = set()
    for licence in licence_directories(root):
        for directory in sorted((licence / "packs").iterdir()):
            if not (directory / PACK_FILE).is_file():
                continue
            try:
                found.update(rule.id for rule in load_pack(directory).rules)
            except (RuleLoadError, OSError):
                _log.warning("bundled_rule_pack_unreadable", pack=directory.name)
    return frozenset(found)


def prompt_rule(candidate: Candidate) -> str:
    """The rule a prompt may name for ``candidate``: its id when the id is public, else a token.

    A rule id is written by whoever wrote the rule. The ids of CodeKavach's own engines and of
    its shipped packs, and the numbered ids a third-party engine fixes itself (``B608``,
    ``G201``), are public. A rule of a project's own pack, a custom Semgrep or Opengrep rule, an
    imported SARIF file or any other engine names its rule as the client likes
    (``kavachbank.loan-festival-bonus-sql``), so the prompt gets ``custom-rule`` and the CWE
    numbers instead.
    """
    rule_id = candidate.rule_id
    engine = candidate.engine
    if engine in _OWN_ENGINES:
        return _safe_rule(rule_id)
    if engine == _RULES_ENGINE and rule_id in _bundled_rule_ids():
        return _safe_rule(rule_id)
    pattern = _ENGINE_RULE_IDS.get(engine)
    if pattern is not None and pattern.fullmatch(rule_id):
        return rule_id
    return CUSTOM_RULE


def _safe_rule(rule_id: str) -> str:
    """``rule_id`` restricted to the characters a prompt fact may hold."""
    cleaned = "".join("_" if char in _RULE_UNSAFE or ord(char) > 127 else char for char in rule_id)
    cleaned = cleaned.lstrip("_.:/-")[:128]
    return cleaned or "unknown"


def _summaries(slice_: CodeSlice) -> tuple[str, ...]:
    """The effect-summary lines the slicer wrote into the stubs, in the fixed grammar only."""
    found: list[str] = []
    for stub in slice_.stubs:
        for line in stub.signature.expose().splitlines():
            text = line.strip()
            for mark in _COMMENT_MARKS:
                if text.startswith(mark):
                    text = text[len(mark) :].strip()
                    break
            else:
                continue
            if len(text) <= MAX_SUMMARY_LENGTH and is_valid_summary(text) and text not in found:
                found.append(text)
    return tuple(found[:MAX_STUB_SUMMARIES])


def _sink_family(summaries: tuple[str, ...]) -> str | None:
    for line in summaries:
        for clause in line.split("; "):
            if clause.startswith(_SINK_CLAUSE):
                return clause[len(_SINK_CLAUSE) :]
    return None


def facts_of(candidate: Candidate, slice_: CodeSlice) -> PayloadFacts:
    """The prompt facts of ``candidate``: rule, CWE, sink family, strategy, stub summaries."""
    summaries = _summaries(slice_)
    return PayloadFacts(
        rule=prompt_rule(candidate),
        cwe=tuple(candidate.cwe),
        sink_family=_sink_family(summaries),
        strategy=slice_.strategy.value,
        stub_summaries=summaries,
    )


def detector_registry(settings: Settings) -> DetectorRegistry:
    """The secret, personal-data and domain-term detectors that ``settings`` enable."""
    registry = register_secret_detectors(DetectorRegistry())
    for detector in pii_detectors(tuple(sorted(settings.privacy.pii_locales))):
        registry.register(detector)
    return register_term_detector(registry, settings)


# What each scan's prepare stage has disclosed, handed to the egress session of the same scan. Both
# stages run in one process; a review that finds no entry (a resumed scan) starts from an empty
# record, which the aggregation budget treats as no disclosure.
_DISCLOSURES: dict[str, ScanDisclosure] = {}
# The path-free policy record of each prepared candidate, handed the same way: candidate id ->
# (policy hash, winning rule key). Every ledger entry of the scan carries both (E25-03).
_POLICIES: dict[str, dict[str, tuple[str, str]]] = {}
# Candidates whose slice would pass the scan or engagement exposure budget (E26-01). Their payloads
# are kept, never recorded as disclosed, and the session's aggregation scanner blocks and ledgers
# each request with ``aggregation_budget``; a resumed scan without this entry re-checks nothing
# here, but the guard still enforces the in-memory per-scan ceiling.
_OVER_BUDGET: dict[str, frozenset[str]] = {}


@contextmanager
def open_egress_session(
    *,
    settings: Settings,
    state_dir: Path,
    scan_id: str,
    consent: ConsentDecision | None,
    dry_run: bool = False,
) -> Iterator[EgressSession]:
    """An ``EgressSession`` over the scan's vault, closed together with the vault.

    This is the composition point of the egress path. It sits here, in the package that already
    owns the vault for the prepare stage, because the LLM layer may not import the vault even
    indirectly (invariant I3, the record-locality contract); ``llm-review`` reaches it by name at
    run time and receives only the session, which has no way to read a mapping record.
    """
    with (
        Vault(
            vault_path(state_dir),
            KeySource(settings.privacy.vault.key_source),
            settings=settings,
            create=False,
        ) as vault,
        EgressSession(
            settings=settings,
            state_dir=state_dir,
            vault=vault,
            scan_id=scan_id,
            consent=consent,
            dry_run=dry_run,
            disclosure=_DISCLOSURES.pop(scan_id, None),
            policy=_POLICIES.pop(scan_id, None),
            over_budget=_OVER_BUDGET.pop(scan_id, frozenset()),
        ) as session,
    ):
        yield session


def _names(
    generator: PseudonymGenerator,
    previous: PseudonymGenerator | None,
    request: tuple[str, str],
    *,
    per_request: bool,
) -> PseudonymGenerator:
    """The generator of one payload: the scan's, or in per_request mode a fresh one per payload.

    A per-request generator is unlinkable from the others: its salt is ``linkage.salt_for`` of
    ``request`` (scan id, request id); its numbers continue after the ones the previous request
    used, so a token never stands for two originals in the scan's vault.
    """
    if not per_request:
        return generator
    after = previous.high_water() if previous is not None else None
    return generator.for_request(request_nonce(*request), after=after)


def _withheld_code(*, never_send: bool, level: PrivacyLevel) -> WithheldCode | None:
    """Why a candidate is withheld, for its policy decision row; ``None`` when not blocked."""
    if never_send:
        return "policy_never_send"
    if not level_available(level):
        return "level_unavailable"  # a level no pipeline delivers fails closed, never downgraded
    return None


class PrivacyPrepareStage:
    """Slices, redacts and pseudonymises every candidate that policy allows to leave."""

    name = "privacy-prepare"
    version = "1"
    requires = frozenset({keys.CANDIDATES, keys.FILES, keys.SYMBOLS, keys.AST})
    optional_requires = frozenset({keys.CALL_GRAPH})
    provides = frozenset(
        {
            keys.PAYLOADS_SANITISED,
            keys.SLICES,
            keys.DISCLOSURE,
            keys.PAYLOAD_INDEX,
            keys.POLICY_DECISIONS,
            keys.FACT_RECORDS,
        }
    )
    # Sanitised text is held by the ledger only and never reloaded from an artefact, so the store
    # keeps the payloads in memory; the slices, the index and the figures are written to disk.
    transient_provides = frozenset({keys.PAYLOADS_SANITISED})
    category = StageCategory.PRIVACY

    def run(self, ctx: RunContext) -> None:  # noqa: PLR0915 - one linear sequence of steps
        """Publish one payload and one slice per candidate that succeeded, and fail the rest."""
        candidates = ctx.artefacts.get_list(keys.CANDIDATES, Candidate)
        files = {file.path: file for file in ctx.artefacts.get_list(keys.FILES, SourceFile)}
        symbols = ctx.artefacts.get(keys.SYMBOLS, SymbolsArtefact)
        ast = ctx.artefacts.get_object(keys.AST)
        callgraph = (
            ctx.artefacts.get(keys.CALL_GRAPH, CallGraph)
            if ctx.artefacts.has(keys.CALL_GRAPH)
            else None
        )
        policy = PolicyEngine.for_scan(
            ctx.config, project_root=ctx.source_root, policy_file=ctx.policy_file
        )
        decisions: list[PolicyDecisionRow] = []
        _, provider = ctx.config.llm.selected_provider()
        tier = provider.effective_trust_tier
        index = ParseIndex(
            files=files,
            ast=ast,  # type: ignore[arg-type]
            symbols=symbols.tables,
            callgraph=callgraph,
            never_send=policy.is_never_send,
        )
        disclosure = ScanDisclosure.for_index(index)
        egress = ctx.config.privacy.egress
        ceiling = egress.aggregation_budget_pct
        provider_id, _ = ctx.config.llm.selected_provider()
        budget_limit = AggregationBudget(
            scan_pct=ceiling,
            engagement_pct=ceiling
            if egress.lifetime_budget_pct is None
            else egress.lifetime_budget_pct,
            provider_pct=egress.provider_budget_pct.get(provider_id, 100.0),
            scope=egress.aggregation_scope,
        )
        over_budget: set[str] = set()
        counted_files, counted_symbols, counted_lines = index.exposure_inventory()
        denominators = Denominators(
            files=counted_files, symbols=counted_symbols, lines=counted_lines
        )
        registry = detector_registry(ctx.config)
        numbering = PlaceholderNumbering(ctx.scan_salt)
        generator = PseudonymGenerator(ctx.scan_salt)
        # per_request: a fresh, unlinkable generator per payload whose numbers continue after
        # the ones already used, so each token still names one original for the restore stage.
        link_mode = LinkMode(ctx.config.privacy.pseudonym.link_mode)
        per_request = requires_fresh_mappings(link_mode)
        previous: PseudonymGenerator | None = None
        privacy = ctx.config.privacy
        if privacy.literals.security_vocabulary_keeplist:
            # A deliberate disclosure (E26-02): generic role and permission words stay in clear.
            _log.warning("security_vocabulary_keeplist_enabled", disclosure="generic_role_words")
        engine = Pseudonymiser(
            project_root=ctx.source_root,
            literals=LiteralPolicy.from_settings(privacy.literals),
            perturbations=enabled_perturbations(privacy.perturb),
        )
        budget = SliceBudget(ctx.config.privacy.slice.max_tokens)
        payloads: list[SanitisedPayload] = []
        slices: list[CodeSlice] = []
        records: list[FactRecord] = []
        extractor = FactExtractor.from_settings(ctx.config)
        withheld = 0
        if ctx.state_dir is None:
            raise RuntimeError("privacy-prepare needs the state directory of the vault")
        apply_retention(ctx.state_dir, ctx.config)  # a no-op unless privacy.vault.retention_days
        with Vault(
            vault_path(ctx.state_dir),
            KeySource(ctx.config.privacy.vault.key_source),
            settings=ctx.config,
            create=True,
        ) as vault:
            account = ExposureAccount(
                index.total_lines,
                path=ctx.state_dir / ACCOUNT_FILE,
                key=key_from_salt(vault.salt()),  # the project salt stays in the vault
                unit=egress.aggregation_unit,
                denominators=denominators,
                retention_days=egress.exposure_retention_days,
            )
            if SALT_MODES[link_mode] == "project":  # per_engagement: one name in every scan
                generator = PseudonymGenerator(
                    salt_for(link_mode, project_salt=vault.salt(), scan_id=str(ctx.scan_id))
                )
            only = frozenset(ctx.config.llm.review_only)
            if only:  # the on-demand review of chosen findings: the others are not reviewed
                candidates = [c for c in candidates if c.fingerprint in only]
            resolved = []
            for candidate in candidates:
                decision = policy.resolve_candidate(
                    [location.path for location in candidate.locations],
                    tier,
                    language=candidate.language.value,
                    rule_id=candidate.rule_id,
                    cwes=tuple(str(c) for c in candidate.cwe),
                )
                level = decision.level
                skip = decision.never_send or level is PrivacyLevel.L0 or not level_available(level)
                block = _withheld_code(never_send=decision.never_send, level=level)
                decisions.append(
                    PolicyDecisionRow.of(candidate.id, decision, withheld=skip, block_code=block)
                )
                resolved.append((candidate, decision, skip))
            limit = ctx.config.llm.effective_review_limit(provider, candidates=len(resolved))
            eligible = sorted(
                (c for c, _, skip in resolved if not skip), key=review_rank
            )  # the fingerprint ends every tie
            # With a limit, candidates are prepared most severe first until ``limit`` payloads
            # exist, so a candidate that cannot be sliced (a secret, a dependency) takes no place.
            queue = resolved if limit is None else sorted(resolved, key=lambda r: review_rank(r[0]))
            limited = 0

            def keep(outcome: _Outcome) -> None:
                """Account for what ``outcome`` discloses, then keep its payload."""
                key = str(outcome.payload.candidate_id)
                if outcome.record is not None:
                    records.append(outcome.record)  # L4: no code line leaves, none disclosed
                elif account.would_exceed(
                    budget_limit,
                    ctx.scan_id,
                    provider_id,
                    outcome.slice_,
                    shown := function_keys(outcome.slice_, index),
                ):
                    over_budget.add(key)  # not disclosed; the guard blocks and ledgers it
                else:
                    account.record(ctx.scan_id, provider_id, outcome.slice_, shown)
                    disclosure.record(outcome.slice_, index)
                payloads.append(outcome.payload)

            for done, (candidate, decision, skip) in enumerate(queue, start=1):
                level = decision.level
                ctx.check_cancelled()
                if skip:
                    withheld += 1
                    continue
                if candidate.kind is CandidateKind.SECRET:
                    # The model would only see the placeholder that replaced the secret: nothing
                    # to review, and the slice of a file full of secrets would repeat once per
                    # secret. Decided before the review limit, so the reason does not depend on it.
                    ctx.fail_item(str(candidate.id), SLICE_FAILED)
                    continue
                if limit is not None and len(payloads) >= limit:
                    # A dependency or configuration finding has no code slice either: it would
                    # not have been sent without the limit, so the limit is not its reason.
                    sliceable = self._sliceable(ctx, candidate, level, index=index, budget=budget)
                    ctx.fail_item(str(candidate.id), REVIEW_LIMIT if sliceable else SLICE_FAILED)
                    limited += sliceable  # kept, not sent
                    continue
                with guard_item(ctx, str(candidate.id), ITEM_EXCEPTION):
                    names = _names(
                        generator,
                        previous,
                        (str(ctx.scan_id), str(candidate.id)),
                        per_request=per_request,
                    )
                    previous = names  # its numbers count as used even if this item fails
                    try:
                        outcome = self._one(
                            ctx,
                            candidate,
                            decision,
                            index=index,
                            extractor=extractor,
                            budget=budget,
                            registry=registry,
                            numbering=numbering,
                            generator=names,
                            engine=engine,
                            vault=vault,
                        )
                    except _FailedError as failure:
                        ctx.fail_item(str(candidate.id), failure.code)
                        continue
                    keep(outcome)
                    slices.append(outcome.slice_)
                if done % 25 == 0:
                    ctx.emit_progress(done, len(candidates), "candidates")
        ctx.emit_progress(len(candidates), len(candidates), "candidates")
        account.save()
        by_id = {str(c.id): c for c in candidates}
        order = {str(c.id): position for position, c in enumerate(eligible)}
        ranked = sorted(
            zip(payloads, slices, strict=True), key=lambda pair: order[str(pair[0].candidate_id)]
        )
        payloads = [payload for payload, _ in ranked]
        slices = [slice_ for _, slice_ in ranked]
        for rank, payload in enumerate(payloads, start=1):
            source = by_id[str(payload.candidate_id)]
            ctx.events.publish(
                ItemQueued(
                    scan_id=ctx.scan_id,
                    stage=self.name,
                    item_id=str(payload.candidate_id),
                    rank=rank,
                    total=len(payloads),
                    severity=source.engine_severity.value if source.engine_severity else None,
                    cwe=tuple(int(c) for c in source.cwe),
                )
            )
        _log.info(
            "payloads_prepared",
            prepared=len(payloads),
            withheld=withheld,
            candidates=len(candidates),
            review_limit=limit,
            not_reviewed=limited,
        )
        _DISCLOSURES[ctx.scan_id] = disclosure
        _OVER_BUDGET[ctx.scan_id] = frozenset(over_budget)
        _POLICIES[ctx.scan_id] = {
            str(row.candidate_id): (row.policy_hash, row.rule_key) for row in decisions
        }
        exposure = account.attestation_rows(provider_id, ctx.scan_id)
        linkability = measure_linkability(payloads)
        exposure = (
            *exposure,
            ("link_mode", link_mode.value),
            ("linkability_shared_pct", f"{100 * linkability.shared_fraction:.2f}"),
            ("linkability_linked_pairs", str(linkability.linked_pairs)),
            ("linkability_co_occurrences", str(linkability.co_occurrences)),
        )
        rows = (
            *disclosure.as_attestation_rows(),
            *exposure,
            ("budget_blocked", str(len(over_budget))),
        )
        ctx.artefacts.put(keys.DISCLOSURE, DisclosureRows(rows=rows))
        ctx.artefacts.put(keys.POLICY_DECISIONS, decisions)
        ctx.artefacts.put(keys.SLICES, slices)
        ctx.artefacts.put(keys.FACT_RECORDS, records)
        ctx.artefacts.put(keys.PAYLOAD_INDEX, [stub_of(payload) for payload in payloads])
        ctx.artefacts.put(keys.PAYLOADS_SANITISED, payloads, persist=False)

    @staticmethod
    def _slice(
        ctx: RunContext,
        candidate: Candidate,
        level: PrivacyLevel,
        *,
        index: ParseIndex,
        budget: SliceBudget,
    ) -> CodeSlice:
        """The original slice ``level`` sends for ``candidate`` (raises ``_FailedError``)."""
        try:
            selector = StrategySelector.from_settings(ctx.config)
            ceiling = plan_for(level).strategy_ceiling
            if ceiling is not None:  # L1 and L2 work on whole files, not the thin slice
                selector = StrategySelector(ceiling=ceiling)
                budget = SliceBudget(budget.max_tokens * UNIT_BUDGET_FACTOR)
            return selector.build(candidate, index, budget=budget)
        except (SlicingError, KeyError):
            raise _FailedError(SLICE_FAILED) from None

    @classmethod
    def _sliceable(
        cls,
        ctx: RunContext,
        candidate: Candidate,
        level: PrivacyLevel,
        *,
        index: ParseIndex,
        budget: SliceBudget,
    ) -> bool:
        """Whether ``candidate`` has a code slice to send (nothing is redacted or recorded)."""
        try:
            cls._slice(ctx, candidate, level, index=index, budget=budget)
        except _FailedError:
            return False
        return True

    @classmethod
    def _one(
        cls,
        ctx: RunContext,
        candidate: Candidate,
        decision: PolicyDecision,
        *,
        index: ParseIndex,
        extractor: FactExtractor,
        budget: SliceBudget,
        registry: DetectorRegistry,
        numbering: PlaceholderNumbering,
        generator: PseudonymGenerator,
        engine: Pseudonymiser,
        vault: Vault,
    ) -> _Outcome:
        level = decision.level
        slice_ = cls._slice(ctx, candidate, level, index=index, budget=budget)
        if level is PrivacyLevel.L4:
            return cls._abstract(ctx, candidate, decision, slice_, index=index, extractor=extractor)
        try:
            layout = engine.layout(slice_, level)
            spans = detect_all(
                RawCode(layout.text),
                path=candidate.locations[0].path,
                language=slice_.language,
                settings=ctx.config,
                registry=registry,
            )
            redaction = Redactor().redact(layout.text, spans, numbering=numbering)
        except RedactionError:
            raise _FailedError(PRIVACY_REDACTION_FAILED) from None
        try:
            result = engine.process(
                slice_,
                redaction,
                salt=ctx.scan_salt,
                level=level,
                scan_id=ctx.scan_id,
                generator=generator,
            )
        except (PseudonymError, NotImplementedError):
            raise _FailedError(PRIVACY_PSEUDONYMISE_FAILED) from None
        try:
            vault.put(result.batch)
        except VaultError:
            raise _FailedError(VAULT_FAILED) from None
        try:
            payload = result.payload.model_copy(update={"facts": facts_of(candidate, slice_)})
        except ValueError:
            raise _FailedError(PRIVACY_VALIDATION_FAILED) from None
        return _Outcome(payload, slice_)

    @staticmethod
    def _abstract(
        ctx: RunContext,
        candidate: Candidate,
        decision: PolicyDecision,
        slice_: CodeSlice,
        *,
        index: ParseIndex,
        extractor: FactExtractor,
    ) -> _Outcome:
        """The L4 outcome: facts and one question as the payload, the slice kept local only."""
        path = candidate.locations[0].path
        if candidate.taint_path is not None:
            path = candidate.taint_path.sink.location.path
        if not index.has_parsed(path):
            raise _FailedError(SLICE_FAILED)
        parsed = index.parsed_of(path)
        symbols = index.symbols_of(path)
        try:
            bundle, facts = extractor.extract_with_index(
                candidate,
                parsed=parsed,
                symbols=symbols,
                taint_path=candidate.taint_path,
                decision=decision,
            )
            payload = build_l4_payload(
                bundle,
                candidate,
                decision,
                rule=prompt_rule(candidate),
                question_set_version=ctx.config.privacy.ir.question_set_version,
            )
        except (AbstractionError, ValueError):
            raise _FailedError(PRIVACY_VALIDATION_FAILED) from None
        record = FactRecord(candidate_id=candidate.id, bundle=bundle, index=facts)
        return _Outcome(payload, slice_, record)
