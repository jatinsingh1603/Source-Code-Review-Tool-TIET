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

**A detector the settings require** (``privacy.detect.ner = "required"``,
``privacy.detect.external_required``) and that cannot be used fails every candidate with
``privacy_detector_unavailable``: nothing is sent, and the deterministic findings are kept. One that
is only asked for is named in the disclosure record, and the scan goes on.

**Protected content.** Code registered with ``codekavach privacy protect`` is compared with every
file before policy is asked about it (``codekavach.privacy.protect``): a file that holds a copy is
withheld like a never-send file, or held to L4 when the registration says so, wherever a payload
would take it from. A store that cannot be read or trusted fails every candidate with
``privacy_protected_unknown``: nothing is sent, and the deterministic findings are kept.

**Business words.** Unless ``privacy.domain_miner.apply`` is ``off``, the words that are common in
this repository and rare in general code are mined first (``privacy.mined``) and hidden like the
listed domain terms. The guard then refuses a request that still holds one. The figures record how
many.

**Review order and quick review.** The payloads are published most severe first (engine severity,
then the CWE family, then engine confidence, then the fingerprint), so the model's verdicts on
critical and high findings arrive first, and each queued candidate is announced with an
``item.queued`` event. With a review limit (``llm.review_limit``, or the provider's
``options.review_limit``) only the N most severe candidates that policy lets leave are prepared at
all; the rest keep their deterministic evidence and are recorded with ``llm_review_limit``, which
the report lists as not reviewed by the model. A candidate with no code slice keeps the reason it
has without a limit, so the limit counts only what it actually held back: ``privacy_slice_failed``
for a secret or a dependency, which has no code to send, ``privacy_slice_language`` for a finding
in a kind of file that is not prepared (no grammar and no form in ``slicing.forms``, or a
configuration file at L4 or with ``privacy.structured.enabled`` off), and
``privacy_slice_unavailable`` for one that no usable slice could be cut around.
``llm.review_only`` (finding fingerprints) restricts the scan's review to those candidates, for the
on-demand review of one finding. Neither changes what one payload contains: every candidate's slice
is still prepared, guarded and sent on its own.

**Settled findings.** A candidate that a suppression or the baseline settles, and in a change scan
one the base has too, is not prepared: no slice, no mapping, no payload and no ledger entry. It
keeps its deterministic result and is recorded with ``finding_suppressed``, ``finding_in_baseline``
or ``existed_before_change``. Discovery then looks at functions the change alters only.

**Two recipients.** With ``llm.local_provider`` a finding at L0 is prepared for that model and for
nobody else, and with ``llm.routing = local_first`` one at L1 to L3 is shown to it first
(``codekavach.privacy.routing``). Each recipient has its own budget and its own record of what it
was shown. Without the setting nothing here changes: an L0 finding gets no payload.

**Several judges.** With ``llm.consensus_models`` one payload goes to several providers. It is
prepared once, for the strictest of their trust tiers, and with coarse labels when any of them may
have no others. It counts as shown to one of them when the review stage is about to ask it
(``ContextService.share``), against the budget of that provider.

**Routes (E17).** With the ``authz`` task on, routers with a route whose guard the analysis could
not verify follow after everything else: one table of stand-ins and fixed words per router
(``privacy.route_map``), at level L4 whatever the level of the scan. No code leaves with it.
In a change scan only the unclear routes that were read from a changed file are asked about.

The original slices are published under ``slices`` (raw code, never readable by an LLM stage) so
that the restore stage and ``privacy inspect`` can show them beside the payloads.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final
from weakref import WeakValueDictionary, finalize

from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import (
    AggregateDecisions,
    Candidate,
    ChangeSet,
    ChangeState,
    ContextRequest,
    Language,
)
from codekavach.core.models.access import AccessMap, AskedRoutes
from codekavach.core.models.disclosure import NOT_PERTURBED, ROLE_HINTS, DisclosureRows
from codekavach.core.models.discovery import ReachableFunction
from codekavach.core.models.effects import TaintEffects
from codekavach.core.models.enums import (
    CandidateKind,
    Confidence,
    PrivacyLevel,
    Severity,
    TrustTier,
)
from codekavach.core.models.payload import (
    SanitisedPayload,
)
from codekavach.core.models.slice import CodeSlice
from codekavach.core.models.verdict import ReviewHint, ReviewRoute
from codekavach.core.notices import BEFORE_CHANGE, KNOWN, SUPPRESSED
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import ConsentDecision, ProtectedStoreRef, RunContext
from codekavach.core.pipeline.events import ItemQueued
from codekavach.core.pipeline.items import (
    ITEM_EXCEPTION,
    PRIVACY_VALIDATION_FAILED,
    guard_extra,
    guard_item,
)
from codekavach.core.pipeline.stage import StageCategory
from codekavach.ingest.encoding import read_source_text
from codekavach.ingest.models import SourceFile
from codekavach.parsing.callgraph import CallGraph
from codekavach.parsing.imports import php_namespaces
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.symbols import SymbolsArtefact
from codekavach.privacy import route_map
from codekavach.privacy.context import (
    ContextService,
    Publish,
    on_site_rows,
    panel_rows,
    policy_view,
)
from codekavach.privacy.detect.build import DetectorSet, build_detectors, run_external
from codekavach.privacy.egress.aggregation import (
    ACCOUNT_FILE,
    Denominators,
    ExposureAccount,
    key_from_salt,
)
from codekavach.privacy.egress.answers import answer_scope
from codekavach.privacy.egress.session import EgressSession
from codekavach.privacy.ir.extract import FactExtractor
from codekavach.privacy.ir.payload import FactRecord, build_l4_payload
from codekavach.privacy.ir.schema import AbstractionError
from codekavach.privacy.levels import LEVEL_PLANS, UNIT_BUDGET_FACTOR, level_available, plan_for
from codekavach.privacy.mined import (
    applicable,
    mine_repository,
    own_names,
    vocabulary_literals,
)
from codekavach.privacy.payload_facts import prompt_rule, stub_of
from codekavach.privacy.policy.decision import DecisionAxis, PolicyDecision
from codekavach.privacy.policy.engine import PolicyEngine
from codekavach.privacy.policy.records import PolicyDecisionRow, WithheldCode
from codekavach.privacy.protect.errors import ProtectError
from codekavach.privacy.protect.match import NO_PROTECTION, Protection, store_path
from codekavach.privacy.protect.store import present
from codekavach.privacy.protect.values import ValueMatcher
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator, hinted_in
from codekavach.privacy.pseudonymise.linkage import (
    SALT_MODES,
    LinkMode,
    measure_linkability,
    request_nonce,
    requires_fresh_mappings,
    salt_for,
)
from codekavach.privacy.pseudonymise.perturb import enabled_perturbations, not_covered
from codekavach.privacy.pseudonymise.policy import LiteralPolicy
from codekavach.privacy.pseudonymise.roles import RoleSource, verified_guards
from codekavach.privacy.redact.numbering import PlaceholderNumbering
from codekavach.privacy.restore.engine import RestoreEngine
from codekavach.privacy.routing import Desk, Routed, route
from codekavach.privacy.sanitise import SanitiseError, Sanitiser
from codekavach.privacy.slicing.base import SlicingError
from codekavach.privacy.slicing.budget import SliceBudget
from codekavach.privacy.slicing.discovery import DISCOVERY_ENGINE, plan_discovery
from codekavach.privacy.slicing.forms import form_of
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.metrics import ScanDisclosure
from codekavach.privacy.slicing.select import StrategySelector
from codekavach.privacy.vault.errors import VaultError
from codekavach.privacy.vault.keys import KeySource
from codekavach.privacy.vault.lifecycle import apply_retention
from codekavach.privacy.vault.salt import vault_path
from codekavach.privacy.vault.store import Vault

_log = get_logger("codekavach.privacy.stages")

_ON_SITE_TIER: Final = TrustTier.LOCAL
SLICE_FAILED: Final = "privacy_slice_failed"
SLICE_LANGUAGE: Final = "privacy_slice_language"
SLICE_UNAVAILABLE: Final = "privacy_slice_unavailable"
# The findings that are about something other than a piece of code.
_NO_CODE: Final = frozenset({CandidateKind.SECRET, CandidateKind.DEPENDENCY})
DETECTOR_UNAVAILABLE: Final = "privacy_detector_unavailable"
PROTECTED_UNKNOWN: Final = "privacy_protected_unknown"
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


def _slice_failure(candidate: Candidate, reason: str) -> str:
    """The item error code of a candidate that cannot be sliced, by what it is and why."""
    if candidate.kind in _NO_CODE:
        return SLICE_FAILED
    return SLICE_LANGUAGE if reason == "unsupported_language" else SLICE_UNAVAILABLE


@dataclass(frozen=True, slots=True)
class _Outcome:
    payload: SanitisedPayload
    slice_: CodeSlice
    record: FactRecord | None = None  # set at L4 only


@dataclass(slots=True)
class _Discovery:
    """The functions no rule flagged that a scan shows the model, and what that discloses."""

    planned: list[tuple[Candidate, PolicyDecision]]
    payloads: list[SanitisedPayload] = field(default_factory=list)
    slices: list[CodeSlice] = field(default_factory=list)
    lines: int = 0  # disclosed for discovery and for nothing else

    def prepare(
        self, ctx: RunContext, one: Callable[[Candidate, PolicyDecision], _Outcome | None]
    ) -> None:
        """Prepare each planned function with ``one``; a failure leaves that function out (I4)."""
        for candidate, decision in self.planned:
            ctx.check_cancelled()
            with guard_extra(lambda: _log.info("discovery_function_not_prepared")):
                outcome = one(candidate, decision)
                if outcome is not None:
                    self.payloads.append(outcome.payload)
                    self.slices.append(outcome.slice_)

    def rows(self) -> tuple[tuple[str, str], ...]:
        """The disclosure figures of discovery, apart from those of the findings."""
        return (
            ("discovery_planned", str(len(self.planned))),
            ("discovery_not_prepared", str(len(self.planned) - len(self.payloads))),
            ("discovery_slices", str(len(self.slices))),
            ("discovery_lines", str(self.lines)),
            ("discovery_tokens", str(sum(each.token_estimate for each in self.slices))),
        )


@dataclass(slots=True)
class _Routes:
    """The routers the model is asked about, each with its table of stand-ins (E17)."""

    asked: list[AskedRoutes] = field(default_factory=list)
    payloads: list[SanitisedPayload] = field(default_factory=list)
    decisions: list[PolicyDecisionRow] = field(default_factory=list)

    def rows(self) -> tuple[tuple[str, str], ...]:
        """The disclosure figures of the tables."""
        return (
            ("route_maps", str(len(self.asked))),
            ("route_map_routes", str(sum(len(each.endpoints) for each in self.asked))),
        )


def _cwe_rank(cwes: tuple[int, ...]) -> int:
    for position, family in enumerate(_CWE_PRIORITY):
        if any(int(number) in family for number in cwes):
            return position
    return len(_CWE_PRIORITY)


def _settled(ctx: RunContext, candidates: Iterable[Candidate]) -> dict[str, str]:
    """Why a candidate needs no review, by its id: old, suppressed or in the baseline.

    A suppression that the change itself adds, or that a rule forbids, settles nothing.
    """
    decided = (
        ctx.artefacts.get(keys.DECISIONS, AggregateDecisions).in_effect()
        if ctx.artefacts.has(keys.DECISIONS)
        else {}
    )
    reasons: dict[str, str] = {}
    for candidate in candidates:
        decision = decided.get(str(candidate.id))
        if decision is not None:
            reasons[str(candidate.id)] = KNOWN if decision.state == "known" else SUPPRESSED
        elif candidate.change is ChangeState.EXISTING:
            reasons[str(candidate.id)] = BEFORE_CHANGE
    return reasons


def _to_review(ctx: RunContext, candidates: list[Candidate]) -> list[Candidate]:
    """The candidates to prepare; every other one is recorded with why it needs no review.

    With ``llm.review_only``, the on-demand review of chosen findings, those and no others.
    """
    only = frozenset(ctx.config.llm.review_only)
    if only:
        return [
            c for c in candidates if not only.isdisjoint((c.fingerprint, *c.earlier_fingerprints))
        ]
    settled = _settled(ctx, candidates)
    for candidate_id, reason in settled.items():
        ctx.fail_item(candidate_id, reason)
    return [c for c in candidates if str(c.id) not in settled]


def _change(ctx: RunContext) -> ChangeSet | None:
    """What a change scan compares with its base; ``None`` for a scan of the whole tree."""
    if not ctx.artefacts.has(keys.CHANGE_SET):
        return None
    change = ctx.artefacts.get(keys.CHANGE_SET, ChangeSet)
    return change if change.resolved else None


def _altered(
    ctx: RunContext, functions: Iterable[ReachableFunction]
) -> Iterable[ReachableFunction]:
    """The functions discovery may choose from: those the change alters, in a change scan."""
    change = _change(ctx)
    if change is None:
        return functions
    files = change.by_path()
    return [
        function
        for function in functions
        if (file := files.get(function.location.path)) is not None
        and file.alters(function.location.start_line, function.location.end_line)
    ]


def _hint(candidate: Candidate, to: ReviewRoute = "default") -> ReviewHint:
    """What the review stage needs to know to size the review; it never enters a prompt."""
    path = candidate.taint_path
    return ReviewHint(
        candidate_id=candidate.id,
        engine_severity=candidate.engine_severity,
        complete_path=path is not None and not path.is_sanitised,
        route=to,
    )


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


def _declared_namespaces(root: Path, files: Iterable[SourceFile]) -> frozenset[str]:
    """The namespaces the PHP files of the project declare.

    A ``use`` below a public vendor's name stays readable, so the client's own namespaces
    of that shape must be known before a payload is made.
    """
    found: set[str] = set()
    for file in files:
        if file.language is Language.PHP:
            found |= php_namespaces(read_source_text(root / file.path))
    return frozenset(found)


def _mined_words(
    ctx: RunContext,
    ast: Mapping[str, ParsedFile],
    symbols: SymbolsArtefact,
    files: Mapping[str, SourceFile],
    reviewed: Iterable[str],
) -> frozenset[str] | None:
    """The business words this scan hides, or ``None`` when the settings do not ask for it.

    Names come from every parsed file. Strings come from the files with a candidate, which are
    parsed for the slices anyway: a string of any other file is not sent.
    """
    miner = ctx.config.privacy.domain_miner
    if not miner.enabled or miner.apply == "off":
        return None
    literals = [
        literal
        for path in sorted(set(reviewed))
        if (parsed := ast.get(path)) is not None
        for literal in vocabulary_literals(path, parsed, ctx.config)
    ]
    languages = {files[path].language for path in symbols.tables if path in files}
    mined = mine_repository(
        symbols.tables,
        literals,
        languages=languages - {Language.UNKNOWN},
        settings=ctx.config,
        own_names=own_names(ctx.config, ctx.source_root),
        limit=miner.max_terms,
    )
    return applicable(mined)


def _reader(ctx: RunContext) -> Callable[[str], str] | None:
    """How a slice reads a configuration file or SQL; ``None`` when the settings withhold them."""
    if not ctx.config.privacy.structured.enabled:
        return None
    root = ctx.source_root
    return lambda path: read_source_text(root / path)


def scan_detectors(
    ctx: RunContext,
    index: ParseIndex,
    paths: Iterable[str],
    *,
    mined: frozenset[str] | None = None,
) -> DetectorSet:
    """The detectors of one scan: what the settings enable and what the external engines found.

    An external engine reads a private copy of the files that code may be sent from; a file that
    policy, ingestion or its size keeps out of every payload is not copied for it.
    """
    external = None
    if ctx.config.privacy.detect.external:
        readable = [path for path in paths if not index.is_excluded(path)[0]]
        external = run_external(ctx.config, readable, ctx.source_root)
    detectors = build_detectors(ctx.config, external=external, mined=mined)
    if detectors.missing:
        _log.warning("required_detector_missing", detectors=list(detectors.missing))
    if detectors.degraded:
        ctx.warn("detector_unavailable")
    return detectors


def _protection(
    settings: Settings,
    state_dir: Path,
    ref: ProtectedStoreRef | None,
    others: Sequence[Path] = (),
) -> Protection | None:
    """The registered code and values of the project, or ``None`` when there is no telling.

    ``None`` means that something was registered and cannot be read: nothing may be sent (I4). The
    vault is opened for its salt, and only when there is a store to open with it. ``others`` are
    the state directories the project could have had: a store left in one of them means that the
    configuration moved the state directory away from what was registered.
    """
    path = store_path(state_dir) if ref is None else ref.path
    if not present(path):
        if any(present(store_path(other)) for other in others):
            _log.warning("protected_content_left_behind")
            return None
        return NO_PROTECTION
    try:
        if ref is not None:
            return Protection.open(path, ref.secret)
        with Vault(
            vault_path(state_dir),
            KeySource(settings.privacy.vault.key_source),
            settings=settings,
            create=False,
        ) as vault:
            return Protection.open(path, vault.salt())
    except (ProtectError, VaultError) as error:
        _log.warning("protected_content_unreadable", error_type=type(error).__name__)
        return None


def _values(protection: Protection | None) -> ValueMatcher | None:
    return None if protection is None else protection.value_matcher()


def _effects(ctx: RunContext) -> TaintEffects:
    """What the taint analysis says about the functions of the project, if it ran."""
    if not ctx.artefacts.has(keys.TAINT_EFFECTS):
        return TaintEffects()
    return ctx.artefacts.get(keys.TAINT_EFFECTS, TaintEffects)


def _role_source(ctx: RunContext, index: ParseIndex) -> RoleSource:
    def parsed(path: str) -> ParsedFile | None:
        try:
            return index.parsed_of(path)
        except KeyError:  # a file that was not parsed
            return None

    if not ctx.artefacts.has(keys.AUTHZ_MAP):  # the access analysis did not run
        return RoleSource(parsed)
    return RoleSource(parsed, verified_guards(ctx.artefacts.get(keys.AUTHZ_MAP, AccessMap)))


def _hinted(payloads: Iterable[SanitisedPayload]) -> tuple[tuple[str, str], ...]:
    """How many payloads show a name with the role that the local analysis found."""
    shown = sum(
        not LEVEL_PLANS[payload.level].names_retained and bool(hinted_in(payload.text.expose()))
        for payload in payloads
    )
    return ((ROLE_HINTS, str(shown)),) if shown else ()


def _not_perturbed(
    ctx: RunContext, payloads: Iterable[SanitisedPayload], slices: Iterable[CodeSlice]
) -> tuple[tuple[str, str], ...]:
    """One figure per perturbation that is on and does not know the language of a payload.

    Without it, and without the warning, the setting would look as if it changed every payload.
    """
    names = enabled_perturbations(ctx.config.privacy.perturb)
    if not names:
        return ()
    languages = {str(slice_.id): slice_.language for slice_ in slices}
    left: dict[str, Counter[str]] = {name: Counter() for name in names}
    for payload in payloads:
        language = languages.get(str(payload.slice_id))
        if language is None or payload.level is PrivacyLevel.L4:  # facts have no structure
            continue
        for name in not_covered(names, language, structured=payload.structured):
            left[name][language.value] += 1
    if any(left.values()):
        ctx.warn("perturbation_not_applied")
    return tuple(
        (
            f"{NOT_PERTURBED}{name}",
            f"{found.total()} ({', '.join(f'{lang} {n}' for lang, n in sorted(found.items()))})",
        )
        for name, found in left.items()
        if found
    )


def _refusal(candidate: Candidate, *, unavailable: str | None) -> str | None:
    """Why ``candidate`` is not prepared whatever its slice looks like, or ``None``.

    For a secret the model would only see the placeholder that replaced it: nothing to review, and
    the slice of a file full of secrets would repeat once per secret. A dependency finding is a
    fact about a published package, so the manifest or lock file it stands in is not sent, whether
    or not that kind of file can be. Both are decided before the review limit, so the reason does
    not depend on the limit.
    """
    if candidate.kind in _NO_CODE:
        return SLICE_FAILED
    return unavailable


# What each scan's prepare stage has disclosed, handed to the egress session of the same scan. Both
# stages run in one process; a review that finds no entry (a resumed scan) starts from an empty
# record, which the aggregation budget treats as no disclosure.
_DISCLOSURES: dict[str, ScanDisclosure] = {}
# The detectors each scan redacted with, handed the same way, so that the guard searches every
# request with the same objects. They hold what an external engine found: never persisted.
_DETECTORS: dict[str, DetectorSet] = {}
# The path-free policy record of each prepared candidate, handed the same way: candidate id ->
# (policy hash, winning rule key). Every ledger entry of the scan carries both (E25-03).
_POLICIES: dict[str, dict[str, tuple[str, str]]] = {}
# Candidates whose slice would pass the scan or engagement exposure budget (E26-01). Their payloads
# are kept, never recorded as disclosed, and the session's aggregation scanner blocks and ledgers
# each request with ``aggregation_budget``; a resumed scan without this entry re-checks nothing
# here, but the guard still enforces the in-memory per-scan ceiling.
_OVER_BUDGET: dict[str, frozenset[str]] = {}
# Whose cached answers each running scan may use: a digest of the salt of its pseudonyms (E22-03).
_ANSWER_SCOPES: dict[str, str] = {}


@dataclass(frozen=True, slots=True)
class _OnSite:
    """What the session of ``llm.local_provider`` or of one of ``llm.consensus_models`` needs."""

    desk: Desk
    detectors: DetectorSet
    policies: dict[str, tuple[str, str]]
    scope: str | None
    withheld: frozenset[str] = frozenset()  # findings this provider may not see


# The local model's half of a scan with ``llm.local_provider``, handed over the same way, and the
# findings nobody but that model may see: the session of any other provider refuses them.
_LOCAL_DESKS: dict[str, _OnSite] = {}
_ON_SITE: dict[str, frozenset[str]] = {}
# The same for each provider of ``llm.consensus_models``, by its id.
_PANEL: dict[str, dict[str, _OnSite]] = {}
# The context service of each running scan. It refers to the parsed repository, so it lives only as
# long as the scan's own artefact store holds it (``privacy.context``, never written to disk).
_SERVICES: WeakValueDictionary[str, ContextService] = WeakValueDictionary()
# What the review stage may do with a payload besides sending it: ask for a wider one (E23-03).
Expander = Callable[[SanitisedPayload, tuple[ContextRequest, ...]], SanitisedPayload | None]


@contextmanager
def _open(
    *,
    settings: Settings,
    state_dir: Path,
    scan_id: str,
    consent: ConsentDecision | None,
    dry_run: bool,
    project_root: Path | None,
    local: bool = False,
    judge: str | None = None,
) -> Iterator[tuple[EgressSession, Vault]]:
    """The scan's vault and an ``EgressSession`` over it, closed together.

    This is the composition point of the egress path. It sits here, in the package that already
    owns the vault for the prepare stage, because the LLM layer may not import the vault even
    indirectly (invariant I3, the record-locality contract); ``llm-review`` reaches it by name at
    run time and receives only the session, which has no way to read a mapping record.

    ``local`` opens the session of ``llm.local_provider``. It sends to that provider only, and the
    other one refuses every finding that is to stay on the client's network. ``judge`` opens the
    session of one of ``llm.consensus_models``, which sends to that provider only.
    """
    service = _SERVICES.get(scan_id)
    if local or judge is not None:
        handed = _LOCAL_DESKS.pop(scan_id) if judge is None else _PANEL[scan_id].pop(judge)
        given: dict[str, Any] = {
            "disclosure": handed.desk.disclosure,
            "policy": handed.policies,
            "over_budget": frozenset(handed.desk.over_budget),
            "detectors": handed.detectors,
            "answer_scope": handed.scope,
            "only_provider": handed.desk.provider_id,
            "on_site": handed.withheld,
        }
    else:
        given = {
            "disclosure": _DISCLOSURES.pop(scan_id, None),
            "policy": _POLICIES.pop(scan_id, None),
            "over_budget": _OVER_BUDGET.pop(scan_id, frozenset()),
            "detectors": _DETECTORS.pop(scan_id, None),
            "answer_scope": _ANSWER_SCOPES.pop(scan_id, None),
            "on_site": _ON_SITE.pop(scan_id, frozenset()),
        }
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
            project_root=project_root,
            **given,
            protected=service.protected_values
            if service is not None
            else _values(_protection(settings, state_dir, None)),
        ) as session,
    ):
        yield session, vault


@contextmanager
def open_egress_session(
    *,
    settings: Settings,
    state_dir: Path,
    scan_id: str,
    consent: ConsentDecision | None,
    dry_run: bool = False,
    project_root: Path | None = None,
) -> Iterator[EgressSession]:
    """The egress session of a scan, for requests that carry no candidate's code."""
    with _open(
        settings=settings,
        state_dir=state_dir,
        scan_id=scan_id,
        consent=consent,
        dry_run=dry_run,
        project_root=project_root,
    ) as (session, _vault):
        yield session


@contextmanager
def open_review_session(
    *,
    settings: Settings,
    state_dir: Path,
    scan_id: str,
    consent: ConsentDecision | None,
    dry_run: bool = False,
    publish: Publish | None = None,
    stage: str = "llm-review",
    project_root: Path | None = None,
    local: bool = False,
    judge: str | None = None,
) -> Iterator[tuple[EgressSession, Expander]]:
    """The egress session of a scan and the callable that answers its context requests.

    The callable is all the review stage learns about the context service: it takes a payload and
    the model's requests and returns a wider payload or ``None``. It is bound to the open vault
    here, in the one package that may hold both. Asked for nothing, it returns the payload itself
    when a finding the local model could not decide may now go to the default provider.

    ``local`` opens the session of ``llm.local_provider`` for the findings routed to it, ``judge``
    that of a provider of ``llm.consensus_models``: asked for nothing, the callable then counts the
    payload as shown to that provider and returns it, or ``None`` when its budget has no room.

    Raises:
        RuntimeError: the context loop is on and the prepare stage of this scan left no service.
            A review that silently ignored the model's requests would look like one that works.
    """
    service = _SERVICES.get(scan_id)
    if service is None and settings.privacy.slice.max_needs_context_rounds > 0:
        raise RuntimeError("the scan has no context service; run privacy-prepare first")
    with _open(
        settings=settings,
        state_dir=state_dir,
        scan_id=scan_id,
        consent=consent,
        dry_run=dry_run,
        project_root=project_root,
        local=local,
        judge=judge,
    ) as (session, vault):
        symbols = RestoreEngine(vault, scan_id=scan_id)

        def expand(
            payload: SanitisedPayload, requests: tuple[ContextRequest, ...]
        ) -> SanitisedPayload | None:
            if service is None:
                return None
            if not requests:
                if judge is not None:
                    return service.share(payload, judge)
                return None if local else service.release(payload)
            return service.expand(
                payload,
                requests,
                store=vault,
                symbols=symbols,
                publish=publish,
                stage=stage,
                local=local,
                judge=judge,
            )

        yield session, expand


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


def _withheld_code(decision: PolicyDecision) -> WithheldCode | None:
    """Why a candidate is withheld, for its policy decision row; ``None`` when not blocked."""
    if decision.never_send:
        by_copy = decision.winner.axis is DecisionAxis.PROTECTED
        return "protected_content" if by_copy else "policy_never_send"
    if not level_available(decision.level):
        return "level_unavailable"  # a level no pipeline delivers fails closed, never downgraded
    return None


class PrivacyPrepareStage:
    """Slices, redacts and pseudonymises every candidate that policy allows to leave."""

    name = "privacy-prepare"
    version = "1"
    requires = frozenset({keys.CANDIDATES, keys.FILES, keys.SYMBOLS, keys.AST})
    optional_requires = frozenset(
        {
            keys.CALL_GRAPH,
            keys.REACHABLE,
            keys.TAINT_EFFECTS,
            keys.CHANGE_SET,
            keys.DECISIONS,
            keys.AUTHZ_MAP,
        }
    )
    provides = frozenset(
        {
            keys.PAYLOADS_SANITISED,
            keys.DISCOVERY_PLAN,
            keys.DISCOVERY_PAYLOADS,
            keys.AUTHZ_ASKED,
            keys.AUTHZ_PAYLOADS,
            keys.SLICES,
            keys.DISCLOSURE,
            keys.PAYLOAD_INDEX,
            keys.REVIEW_HINTS,
            keys.POLICY_DECISIONS,
            keys.FACT_RECORDS,
            keys.CONTEXT_SERVICE,
        }
    )
    # Sanitised text is held by the ledger only and never reloaded from an artefact, so the store
    # keeps the payloads in memory; the slices, the index and the figures are written to disk. The
    # context service refers to the parsed repository and the pseudonym generator: memory only.
    transient_provides = frozenset(
        {
            keys.PAYLOADS_SANITISED,
            keys.DISCOVERY_PAYLOADS,
            keys.AUTHZ_PAYLOADS,
            keys.CONTEXT_SERVICE,
        }
    )
    category = StageCategory.PRIVACY

    def run(  # noqa: PLR0912, PLR0915 - one linear sequence of steps
        self, ctx: RunContext
    ) -> None:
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
        if ctx.state_dir is None:
            raise RuntimeError("privacy-prepare needs the state directory of the vault")
        protection = _protection(
            ctx.config, ctx.state_dir, ctx.protected_store, ctx.other_state_dirs
        )
        policy = PolicyEngine.for_scan(
            ctx.config,
            project_root=ctx.source_root,
            policy_file=ctx.policy_file,
            protected=(protection or NO_PROTECTION).code_matcher(
                ast,  # type: ignore[arg-type]
                lambda path: path in files and form_of(path, files[path].language) is not None,
            ),
        )
        decisions: list[PolicyDecisionRow] = []
        _, provider = ctx.config.llm.selected_provider()
        tiers = ctx.config.llm.recipient_tiers()
        tier = policy.governing_tier(tiers)
        index = ParseIndex(
            files=files,
            ast=ast,  # type: ignore[arg-type]
            symbols=symbols.tables,
            callgraph=callgraph,
            never_send=policy.is_never_send,
            read_structured=_reader(ctx),
            effects=_effects(ctx),
        )
        egress = ctx.config.privacy.egress
        provider_id, _ = ctx.config.llm.selected_provider()
        desk = Desk.of(provider_id, provider, ctx.config, index)
        disclosure = desk.disclosure
        panel = [Desk.of(*each, ctx.config, index) for each in ctx.config.llm.panel()]
        own = ctx.config.llm.local_review()
        local = None if own is None else Desk.of(*own, ctx.config, index)
        counted_files, counted_symbols, counted_lines = index.exposure_inventory()
        denominators = Denominators(
            files=counted_files, symbols=counted_symbols, lines=counted_lines
        )
        found = candidates
        candidates = _to_review(ctx, found)
        reviewed = [path for c in candidates for path in {loc.path for loc in c.locations}]
        mined = _mined_words(ctx, ast, symbols, files, reviewed)  # type: ignore[arg-type]
        detectors = scan_detectors(ctx, index, files, mined=mined)
        unavailable = DETECTOR_UNAVAILABLE if detectors.missing else None
        if protection is None:
            unavailable = PROTECTED_UNKNOWN
        blocked = unavailable is not None
        numbering = PlaceholderNumbering(ctx.scan_salt)
        hints = ctx.config.privacy.pseudonym.role_hints
        generator = PseudonymGenerator(ctx.scan_salt, role_hints=hints)
        scanned_names = frozenset(index.names())
        generator.reserve(scanned_names)
        # per_request: a fresh, unlinkable generator per payload whose numbers continue after
        # the ones already used, so each token still names one original for the restore stage.
        link_mode = LinkMode(ctx.config.privacy.pseudonym.link_mode)
        per_request = requires_fresh_mappings(link_mode)
        previous: PseudonymGenerator | None = None
        answers_salt = ctx.scan_salt
        privacy = ctx.config.privacy
        if privacy.literals.security_vocabulary_keeplist:
            # A deliberate disclosure (E26-02): generic role and permission words stay in clear.
            _log.warning("security_vocabulary_keeplist_enabled", disclosure="generic_role_words")
        engine = Pseudonymiser(
            project_root=ctx.source_root,
            internal_names=_declared_namespaces(ctx.source_root, files.values()),
            literals=LiteralPolicy.from_settings(privacy.literals),
            perturbations=enabled_perturbations(privacy.perturb),
        )
        budget = SliceBudget.from_settings(ctx.config)
        payloads: list[SanitisedPayload] = []
        slices: list[CodeSlice] = []
        records: list[FactRecord] = []
        extractor = FactExtractor.from_settings(ctx.config)
        withheld = 0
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
                    salt_for(link_mode, project_salt=vault.salt(), scan_id=str(ctx.scan_id)),
                    role_hints=hints,
                )
                generator.reserve(scanned_names)
                answers_salt = vault.salt()
            _ANSWER_SCOPES[ctx.scan_id] = answer_scope(answers_salt.reveal())
            sanitiser = Sanitiser(
                settings=ctx.config,
                registry=detectors.registry,
                numbering=numbering,
                engine=engine,
                salt=ctx.scan_salt,
                scan_id=str(ctx.scan_id),
                coarse=any(privacy.redact.coarse_for(each) for each in tiers),
                index=index,
                roles=_role_source(ctx, index) if hints else None,
            )
            resolved = []
            routes_of: dict[str, Routed] = {}
            for candidate in candidates:
                decide = partial(
                    policy.resolve_candidate,
                    [location.path for location in candidate.locations],
                    language=candidate.language.value,
                    rule_id=candidate.rule_id,
                    cwes=tuple(str(c) for c in candidate.cwe),
                )
                told = decide(tier=tier)
                routed = route(told, policy, ctx.config, local=partial(decide, tier=_ON_SITE_TIER))
                routes_of[str(candidate.id)] = routed
                decision = routed.decision
                level = decision.level
                skip = decision.never_send or level is PrivacyLevel.L0 or not level_available(level)
                block = _withheld_code(decision)
                decisions.append(
                    PolicyDecisionRow.of(
                        candidate.id,
                        told if routed.on_site else decision,
                        withheld=skip,
                        block_code=block,
                        on_site=level if routed.on_site else None,
                    )
                )
                resolved.append((candidate, decision, skip))
            shares = Counter(each.route == "default" for each in routes_of.values())
            limit = ctx.config.llm.effective_review_limit(provider, candidates=len(resolved))
            local_limit = (
                None
                if local is None
                else ctx.config.llm.effective_review_limit(local.provider, candidates=shares[False])
            )
            eligible = sorted(
                (c for c, _, skip in resolved if not skip), key=review_rank
            )  # the fingerprint ends every tie
            # With a limit, candidates are prepared most severe first until ``limit`` payloads
            # exist, so a candidate that cannot be sliced (a secret, a dependency) takes no place.
            limits = (limit, local_limit)
            queue = (
                resolved
                if limits == (None, None)
                else sorted(resolved, key=lambda r: review_rank(r[0]))
            )
            limited = 0

            def keep(outcome: _Outcome) -> None:
                """Account for what ``outcome`` discloses, then keep its payload."""
                key = str(outcome.payload.candidate_id)
                to = desk_of(key)
                if outcome.record is not None:
                    records.append(outcome.record)  # L4: no code line leaves, none disclosed
                elif not to.record(account, str(ctx.scan_id), outcome.slice_, index):
                    to.over_budget.add(key)  # not disclosed; the guard blocks and ledgers it
                to.prepared += 1
                payloads.append(outcome.payload)

            def desk_of(key: str) -> Desk:
                """Who is shown the finding ``key`` first."""
                return desk if local is None or routes_of[key].route == "default" else local

            for done, (candidate, decision, skip) in enumerate(queue, start=1):
                level = decision.level
                ctx.check_cancelled()
                if skip:
                    withheld += 1
                    continue
                if (refusal := _refusal(candidate, unavailable=unavailable)) is not None:
                    ctx.fail_item(str(candidate.id), refusal)
                    continue
                key = str(candidate.id)
                to = desk_of(key)
                on_site = routes_of[key].on_site
                most = limit if to is desk else local_limit
                if most is not None and to.prepared >= most:
                    # A finding that has no slice would not have been sent without the limit, so
                    # the limit is not its reason.
                    view = policy_view(index, policy, tier, candidate, level, on_site=on_site)
                    refused = self._unsliceable(ctx, candidate, level, index=view, budget=budget)
                    ctx.fail_item(str(candidate.id), refused or REVIEW_LIMIT)
                    limited += refused is None  # kept, not sent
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
                            index=policy_view(
                                index, policy, tier, candidate, level, on_site=on_site
                            ),
                            extractor=extractor,
                            budget=budget,
                            sanitiser=sanitiser,
                            generator=names,
                            vault=vault,
                        )
                    except SanitiseError as failure:
                        ctx.fail_item(str(candidate.id), failure.code)
                        continue
                    keep(outcome)
                    slices.append(outcome.slice_)
                if done % 25 == 0:
                    ctx.emit_progress(done, len(candidates), "candidates")
            # Discovery (issue 247) comes last: findings are prepared first, and what they would
            # have sent is the same with and without it.
            extra = _Discovery(
                self._plan(
                    ctx,
                    found,  # a function with an old or suppressed finding is not shown either
                    index,
                    policy,
                    tier,
                    reviewed=len(payloads),
                    blocked=blocked,
                )
            )
            before = disclosure.union_lines

            def discover(candidate: Candidate, decision: PolicyDecision) -> _Outcome | None:
                """The outcome for one planned function; ``None`` when a budget has no room."""
                nonlocal previous
                request = (str(ctx.scan_id), str(candidate.id))
                previous = _names(generator, previous, request, per_request=per_request)
                outcome = self._one(
                    ctx,
                    candidate,
                    decision,
                    index=policy_view(index, policy, tier, candidate, decision.level),
                    extractor=extractor,
                    budget=budget,
                    sanitiser=sanitiser,
                    generator=previous,
                    vault=vault,
                )
                if not desk.record(account, str(ctx.scan_id), outcome.slice_, index):
                    return None  # no finding needs it: no request is made and nothing leaves
                return outcome

            extra.prepare(ctx, discover)
            extra.lines = disclosure.union_lines - before
            decisions += [PolicyDecisionRow.of(c.id, d, withheld=False) for c, d in extra.planned]
        before_routes = len(payloads) + len(extra.payloads)
        routes = self._routes(ctx, index, policy, tier, reviewed=before_routes, blocked=blocked)
        decisions += routes.decisions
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
        _DETECTORS[ctx.scan_id] = detectors
        _OVER_BUDGET[ctx.scan_id] = frozenset(desk.over_budget)
        policies = {str(row.candidate_id): (row.policy_hash, row.rule_key) for row in decisions}
        _POLICIES[ctx.scan_id] = policies
        on_site_ids = frozenset(key for key, each in routes_of.items() if each.on_site)
        if local is not None and local.prepared:
            scope = _ANSWER_SCOPES.get(ctx.scan_id)
            _LOCAL_DESKS[ctx.scan_id] = _OnSite(local, detectors, policies, scope)
        if on_site_ids:
            _ON_SITE[ctx.scan_id] = on_site_ids
        if panel:
            scope = _ANSWER_SCOPES.get(ctx.scan_id)
            _PANEL[ctx.scan_id] = {
                each.provider_id: _OnSite(each, detectors, policies, scope, on_site_ids)
                for each in panel
            }
        exposure = account.attestation_rows(provider_id, ctx.scan_id)
        # what one recipient could link; a payload that stays on the client's network is not of them
        may_leave = [each for each in payloads if str(each.candidate_id) not in on_site_ids]
        linkability = measure_linkability([*may_leave, *extra.payloads])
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
            ("budget_blocked", str(len(desk.over_budget))),
            *detectors.rows(),
        )
        rows = (*rows, *(() if local is None else on_site_rows(local, len(on_site_ids))))
        rows = (*rows, *(row for each in panel for row in panel_rows(each)))
        unperturbed = _not_perturbed(ctx, [*payloads, *extra.payloads], [*slices, *extra.slices])
        rows = (*rows, *unperturbed)
        rows = (*rows, *(_hinted([*payloads, *extra.payloads]) if hints else ()))
        rows = (*rows, *(extra.rows() if ctx.config.llm.discovers else ()))
        rows = (*rows, *(routes.rows() if ctx.config.llm.asks_about_routes else ()))
        # A context round may meet names and secrets no payload has yet, in an order that depends on
        # which review asks first: they are numbered by what they are (invariant I5).
        generator.seal()
        numbering.seal()
        service = ContextService(
            settings=ctx.config,
            index=index,
            policy=policy,
            tier=tier,
            sanitiser=sanitiser,
            generator=generator,
            account=account,
            desk=desk,
            scan_id=str(ctx.scan_id),
            candidates=by_id,
            prepared=ranked,
            rows=rows,
            protected_values=_values(protection),
            local=local,
            panel=panel,
            on_site=on_site_ids,
            first=[key for key, each in routes_of.items() if each.route == "local_first"],
            release_limit=limit,
        )
        _SERVICES[ctx.scan_id] = service
        if panel:  # a judge that was never asked leaves nothing behind when the scan is over
            finalize(service, _PANEL.pop, ctx.scan_id, None)
        ctx.artefacts.put(keys.CONTEXT_SERVICE, service, persist=False)
        ctx.artefacts.put(keys.DISCLOSURE, DisclosureRows(rows=rows))
        ctx.artefacts.put(keys.POLICY_DECISIONS, decisions)
        ctx.artefacts.put(keys.SLICES, [*slices, *extra.slices])
        ctx.artefacts.put(keys.FACT_RECORDS, records)
        # every payload that may leave, so that the ledger can be checked against it
        ctx.artefacts.put(
            keys.PAYLOAD_INDEX,
            [stub_of(payload) for payload in (*payloads, *extra.payloads, *routes.payloads)],
        )
        ctx.artefacts.put(keys.DISCOVERY_PLAN, [candidate for candidate, _ in extra.planned])
        ctx.artefacts.put(keys.DISCOVERY_PAYLOADS, extra.payloads, persist=False)
        ctx.artefacts.put(keys.AUTHZ_ASKED, routes.asked)
        ctx.artefacts.put(keys.AUTHZ_PAYLOADS, routes.payloads, persist=False)
        ctx.artefacts.put(
            keys.REVIEW_HINTS,
            [
                _hint(by_id[str(each.candidate_id)], routes_of[str(each.candidate_id)].route)
                for each in payloads
            ],
        )
        ctx.artefacts.put(keys.PAYLOADS_SANITISED, payloads, persist=False)

    @staticmethod
    def _plan(
        ctx: RunContext,
        candidates: list[Candidate],
        index: ParseIndex,
        policy: PolicyEngine,
        tier: TrustTier,
        *,
        reviewed: int,
        blocked: bool = False,
    ) -> list[tuple[Candidate, PolicyDecision]]:
        """The functions discovery shows the model, each with its policy decision (issue 247).

        Empty unless the discover task is on, and when ``blocked`` (a required detector is
        missing). A file at L0 or L4 is left out: no code of it may be
        sent, and there is no fact to state about a weakness nobody has suggested yet.
        """
        if not ctx.config.llm.discovers or blocked:
            return []
        if not ctx.artefacts.has(keys.REACHABLE):
            _log.warning("discovery_not_planned", reason="no_reachability")
            return []
        decided: dict[tuple[str, str], PolicyDecision] = {}

        def decide(path: str, rule_id: str = DISCOVERY_ENGINE) -> PolicyDecision:
            key = (path, rule_id)
            if key not in decided:
                decided[key] = policy.resolve_candidate(
                    [path], tier, language=index.language_of(path).value, rule_id=rule_id, cwes=()
                )
            return decided[key]

        def sendable(decision: PolicyDecision) -> bool:
            level = decision.level
            withheld = decision.never_send or level in {PrivacyLevel.L0, PrivacyLevel.L4}
            return not withheld and level_available(level)

        found = plan_discovery(
            index,
            _altered(ctx, ctx.artefacts.get_list(keys.REACHABLE, ReachableFunction)),
            candidates,
            limit=ctx.config.llm.discovery_room(reviewed),
            allowed=lambda path: sendable(decide(path)),
        )
        chosen = [(each, decide(each.locations[0].path, each.rule_id)) for each in found]
        return [(each, decision) for each, decision in chosen if sendable(decision)]

    @staticmethod
    def _routes(
        ctx: RunContext,
        index: ParseIndex,
        policy: PolicyEngine,
        tier: TrustTier,
        *,
        reviewed: int,
        blocked: bool,
    ) -> _Routes:
        """The routers whose unclear routes the model is asked about, as tables of stand-ins (E17).

        Empty unless the authz task is on, and when ``blocked`` (a required detector is missing).
        A router is left out when policy withholds any file its rows were read from. A table that
        does not keep its closed shape is dropped (I4).
        """
        made = _Routes()
        if not ctx.config.llm.asks_about_routes or blocked:
            return made
        if not ctx.artefacts.has(keys.AUTHZ_MAP):
            _log.warning("routes_not_asked_about", reason="no_access_map")
            return made

        def decide(paths: Sequence[str]) -> PolicyDecision:
            return policy.resolve_candidate(
                paths,
                tier,
                language=index.language_of(paths[0]).value,
                rule_id=route_map.RULE,
                cwes=tuple(map(str, route_map.CWES)),
            )

        def allowed(paths: Sequence[str]) -> bool:
            if any(index.is_excluded(path)[0] for path in paths):
                return False
            decision = decide(paths)
            withheld = decision.never_send or decision.level is PrivacyLevel.L0
            return not withheld and level_available(decision.level)

        change = _change(ctx)
        for asked in route_map.plan_route_maps(
            ctx.artefacts.get(keys.AUTHZ_MAP, AccessMap),
            limit=ctx.config.llm.authz_room(reviewed),
            allowed=allowed,
            changed=None if change is None else change.by_path(),
        ):
            try:
                payload = route_map.route_map_payload(asked)
            except route_map.RouteMapError:
                _log.warning("route_map_not_prepared")
                continue
            row = PolicyDecisionRow.of(asked.candidate_id, decide(asked.files), withheld=False)
            made.asked.append(asked)
            made.payloads.append(payload)
            made.decisions.append(row)
        return made

    @staticmethod
    def _slice(
        ctx: RunContext,
        candidate: Candidate,
        level: PrivacyLevel,
        *,
        index: ParseIndex,
        budget: SliceBudget,
    ) -> CodeSlice:
        """The original slice ``level`` sends for ``candidate`` (raises ``SanitiseError``)."""
        try:
            selector = StrategySelector.from_settings(ctx.config)
            ceiling = plan_for(level).strategy_ceiling
            if ceiling is not None:  # L1 and L2 work on whole files, not the thin slice
                selector = StrategySelector(ceiling=ceiling)
                budget = SliceBudget.from_settings(ctx.config, factor=UNIT_BUDGET_FACTOR)
            return selector.build(candidate, index, budget=budget)
        except (SlicingError, KeyError) as error:
            reason = error.reason if isinstance(error, SlicingError) else "unknown_file"
            raise SanitiseError(_slice_failure(candidate, reason)) from None

    @classmethod
    def _unsliceable(
        cls,
        ctx: RunContext,
        candidate: Candidate,
        level: PrivacyLevel,
        *,
        index: ParseIndex,
        budget: SliceBudget,
    ) -> str | None:
        """Why ``candidate`` has no code slice to send, or ``None`` when it has one.

        Nothing is redacted or recorded.
        """
        try:
            cls._slice(ctx, candidate, level, index=index, budget=budget)
        except SanitiseError as failure:
            return failure.code
        return None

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
        sanitiser: Sanitiser,
        generator: PseudonymGenerator,
        vault: Vault,
    ) -> _Outcome:
        level = decision.level
        slice_ = cls._slice(ctx, candidate, level, index=index, budget=budget)
        if level is PrivacyLevel.L4:
            return cls._abstract(ctx, candidate, decision, slice_, index=index, extractor=extractor)
        payload, batch = sanitiser.run(candidate, slice_, level, generator=generator)
        try:
            vault.put(batch)
        except VaultError:
            raise SanitiseError(VAULT_FAILED) from None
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
        if not index.has_parsed(path):  # a configuration file: no facts can be stated about it
            raise SanitiseError(_slice_failure(candidate, "unsupported_language"))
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
            raise SanitiseError(PRIVACY_VALIDATION_FAILED) from None
        record = FactRecord(candidate_id=candidate.id, bundle=bundle, index=facts)
        return _Outcome(payload, slice_, record)
