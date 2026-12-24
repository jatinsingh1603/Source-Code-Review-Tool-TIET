"""``RestoreStage``: from ``verdicts.raw`` to ``verdicts.restored`` (E10-02).

Owning epic: E10 (issue E10-02). Category ``RESTORE``, so the failure policy is fail closed
(invariant I4): a stage-level exception aborts the scan's egress path, while one malformed verdict
is reported with ``RunContext.fail_item`` through ``guard_item`` and the others are still restored
and published. The vault is opened once for the stage and closed when the block exits, even on an
exception; it is opened without creating a file (``create=False``), because a scan that restores
without a vault has nothing to restore against.

The slice key is ``keys.SLICES`` (E13-02); privacy-prepare writes the original slice per candidate.
The stage reads ``candidates`` only as a declared dependency; it does not use its content.

An L4 payload (E27-02) is restored by ``restore_abstract`` against its record under
``privacy.facts``: no vault lookup, and the cited fact lines are traced to the locations the fact
extractor recorded. A verdict on an L4 payload with no record fails that candidate closed.

**Context rounds (E23-03).** A verdict may be about a payload that a context round widened, and its
cited lines are lines of that payload. The verdict names its payload by hash, and the stage restores
it against that payload and the slice it was built from, never against the first one. What the
rounds disclosed is written here too, for the report, ``privacy inspect`` and the attestation: the
slice and the stub of every further payload, and the disclosure figures with the rounds counted.
"""

from collections.abc import Callable

from pydantic import BaseModel

from codekavach.core.log import get_logger
from codekavach.core.models.access import AskedRoutes, RouteAnswer
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.models.discovery import DiscoveryResults
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.finding import ModelDiscovery, ModelReading
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.slice import CodeSlice
from codekavach.core.models.verdict import (
    CandidateVerdict,
    DiscoveryAnswer,
    LLMVerdict,
    OtherAnswer,
    ReviewProvenance,
)
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.items import RESTORE_FAILED, guard_extra, guard_item
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.base import ArtefactTypeError
from codekavach.privacy.context import ContextService, Expansion
from codekavach.privacy.ir.payload import FactRecord
from codekavach.privacy.payload_facts import stub_of
from codekavach.privacy.restore.engine import RestoreEngine
from codekavach.privacy.restore.errors import RestoreError
from codekavach.privacy.restore.facts import restore_abstract
from codekavach.privacy.restore.models import RestoredReason, RestoredVerdict
from codekavach.privacy.restore.routes import restore_routes
from codekavach.privacy.vault.keys import KeySource
from codekavach.privacy.vault.salt import vault_path
from codekavach.privacy.vault.store import Vault

_log = get_logger("codekavach.privacy.restore")


def _expansions(ctx: RunContext) -> tuple[Expansion, ...]:
    """What the context rounds of this scan produced; publishes the record of it."""
    service = (
        ctx.artefacts.get_object(keys.CONTEXT_SERVICE)
        if ctx.artefacts.has(keys.CONTEXT_SERVICE)
        else None
    )
    if not isinstance(service, ContextService):
        ctx.artefacts.put(keys.EXPANDED_SLICES, [])
        ctx.artefacts.put(keys.EXPANDED_INDEX, [])
        rows = (
            ctx.artefacts.get(keys.DISCLOSURE, DisclosureRows)
            if ctx.artefacts.has(keys.DISCLOSURE)
            else DisclosureRows()
        )
        ctx.artefacts.put(keys.DISCLOSED, rows)
        return ()
    made = service.expansions
    ctx.artefacts.put(keys.EXPANDED_SLICES, [item.slice_ for item in made])
    ctx.artefacts.put(keys.EXPANDED_INDEX, [stub_of(item.payload) for item in made])
    ctx.artefacts.put(keys.DISCLOSED, service.disclosure_rows())
    return made


def _decided(answer: RestoredVerdict, raw: CandidateVerdict) -> RestoredVerdict:
    """``answer`` with the request it came from and what all answers decided together.

    The restored text is the representative answer's; when the vote decided nothing the verdict is
    null, whatever that one answer said.
    """
    decided = None if answer.verdict_dropped else raw.decision
    return answer.evolve(provenance=raw.provenance, consensus=raw.consensus, is_vulnerable=decided)


def _reading(
    item: CandidateVerdict,
    other: OtherAnswer,
    restore: Callable[[CandidateVerdict, LLMVerdict, ReviewProvenance], RestoredVerdict],
) -> tuple[ModelReading, RestoredReason]:
    """What another model said and what that rests on, in real names.

    Without its words, and with a reason that holds nothing, when they cannot be restored.
    """
    said, reason = "", RestoredReason(verdict_dropped=True)
    with guard_extra(lambda: _log.info("other_answer_not_restored")):
        found = restore(item, other.verdict, other.provenance)
        said, reason = (
            found.reasoning,
            RestoredReason(
                verdict_dropped=found.verdict_dropped,
                cited_locations=found.cited_locations,
                sanitiser=found.sanitiser,
                dropped_claims=found.dropped_claims,
            ),
        )
    source = other.provenance
    reading = ModelReading(
        provider=source.provider,
        model=source.model,
        reasoning=said[:4000],
        ledger_seq=source.ledger_seq,
        from_cache=source.from_cache,
    )
    return reading, reason


def _read[Model: BaseModel](ctx: RunContext, key: str, model: type[Model]) -> list[Model]:
    """The models under ``key``, whether the store persisted them or holds them transiently.

    Payloads hold ``SanitisedText`` and slices hold ``RawCode``, which a persisted artefact does
    not reload, so the store may keep them as transient objects; both forms are read here.
    """
    try:
        return ctx.artefacts.get_list(key, model)
    except ArtefactTypeError:
        value = ctx.artefacts.get_object(key)
        if isinstance(value, (list, tuple)) and all(isinstance(item, model) for item in value):
            return list(value)
        raise RestoreError(f"artefact {key!r} does not hold the expected records") from None


def _discovery(ctx: RunContext) -> DiscoveryResults:
    """What the model suggested about the functions no rule flagged, in real names (issue 247).

    An answer that cannot be restored is dropped whole; no finding depends on it.
    """
    planned = None
    if ctx.config.llm.discovers:
        plan = keys.DISCOVERY_PLAN
        planned = len(ctx.artefacts.get_list(plan, Candidate)) if ctx.artefacts.has(plan) else 0
    answers = (
        _read(ctx, keys.DISCOVERY_RAW, DiscoveryAnswer)
        if ctx.artefacts.has(keys.DISCOVERY_RAW)
        else []
    )
    if not answers:
        return DiscoveryResults(planned=planned)
    if ctx.state_dir is None:
        raise RestoreError("restoration needs the state directory of the vault")
    payloads = {
        str(payload.candidate_id): payload
        for payload in _read(ctx, keys.DISCOVERY_PAYLOADS, SanitisedPayload)
    }
    slices = {str(slice_.candidate_id): slice_ for slice_ in _read(ctx, keys.SLICES, CodeSlice)}
    issues: list[ModelDiscovery] = []
    unrestored = 0

    def failed() -> None:
        nonlocal unrestored
        unrestored += 1

    with Vault(
        vault_path(ctx.state_dir),
        KeySource(ctx.config.privacy.vault.key_source),
        settings=ctx.config,
        create=False,
    ) as vault:
        engine = RestoreEngine(vault, scan_id=ctx.scan_id)
        for answer in answers:
            with guard_extra(failed):
                key = str(answer.candidate_id)
                issues.extend(engine.restore_discovery(answer, payloads[key], slices[key]))
    suggested = sum(len(answer.hotspots) for answer in answers)
    issues.sort(key=_discovery_order)
    _log.info("discoveries_restored", issues=len(issues), suggested=suggested, failed=unrestored)
    return DiscoveryResults(
        planned=planned,
        reviewed=len(answers) - unrestored,
        dropped=suggested - len(issues),
        issues=tuple(issues),
    )


def _with_routes(ctx: RunContext, found: DiscoveryResults) -> DiscoveryResults:
    """``found`` with what the model suspects about unclear routes, compared with the map (E17)."""
    has = ctx.artefacts.has
    if not (ctx.config.llm.asks_about_routes and has(keys.AUTHZ_RAW) and has(keys.AUTHZ_ASKED)):
        return found
    answers = _read(ctx, keys.AUTHZ_RAW, RouteAnswer)
    asked = {str(each.candidate_id): each for each in _read(ctx, keys.AUTHZ_ASKED, AskedRoutes)}
    issues: list[ModelDiscovery] = []
    dropped = reviewed = 0
    for answer in answers:
        with guard_extra(lambda: _log.info("routes_not_restored")):
            restored, unknown = restore_routes(answer, asked[str(answer.candidate_id)])
            issues += restored
            dropped += unknown
            reviewed += 1
    return found.model_copy(
        update={
            "issues": tuple(sorted((*found.issues, *issues), key=_discovery_order)),
            "dropped": found.dropped + dropped,
            "routers_planned": len(asked),
            "routers_reviewed": reviewed,
        }
    )


def _discovery_order(item: ModelDiscovery) -> tuple[int, str, int, int, str]:
    """What the model stood by first, then by place."""
    order = ("confirmed", "not_checked", "not_confirmed").index(item.verification)
    return order, item.location.path, item.location.start_line, item.cwe, item.title


class RestoreStage:
    """Restores every raw verdict of the scan against its payload and slice."""

    name = "restore"
    requires = frozenset({keys.VERDICTS_RAW, keys.PAYLOADS_SANITISED, keys.SLICES, keys.CANDIDATES})
    optional_requires = frozenset(
        {
            keys.FACT_RECORDS,
            keys.CONTEXT_SERVICE,
            keys.DISCLOSURE,
            keys.DISCOVERY_RAW,
            keys.DISCOVERY_PLAN,
            keys.DISCOVERY_PAYLOADS,
            keys.AUTHZ_RAW,
            keys.AUTHZ_ASKED,
        }
    )
    provides = frozenset(
        {
            keys.VERDICTS_RESTORED,
            keys.EXPANDED_SLICES,
            keys.EXPANDED_INDEX,
            keys.DISCLOSED,
            keys.DISCOVERY,
        }
    )
    category = StageCategory.RESTORE
    version = "2"  # 2: what the other models rest on

    def run(self, ctx: RunContext) -> None:
        """Restore each verdict, isolate failures per candidate and publish the restored list."""
        verdicts = _read(ctx, keys.VERDICTS_RAW, CandidateVerdict)
        expanded = _expansions(ctx)
        ctx.artefacts.put(keys.DISCOVERY, _with_routes(ctx, _discovery(ctx)))
        if not verdicts:
            ctx.artefacts.put(keys.VERDICTS_RESTORED, [])
            return
        payloads = {
            payload.candidate_id: payload
            for payload in _read(ctx, keys.PAYLOADS_SANITISED, SanitisedPayload)
        }
        slices = {slice_.candidate_id: slice_ for slice_ in _read(ctx, keys.SLICES, CodeSlice)}
        wider = {(e.payload.candidate_id, e.payload.payload_hash): e for e in expanded}
        records = (
            {record.candidate_id: record for record in _read(ctx, keys.FACT_RECORDS, FactRecord)}
            if ctx.artefacts.has(keys.FACT_RECORDS)
            else {}
        )
        if ctx.state_dir is None:
            raise RestoreError("restoration needs the state directory of the vault")
        restored: list[RestoredVerdict] = []
        with Vault(
            vault_path(ctx.state_dir),
            KeySource(ctx.config.privacy.vault.key_source),
            settings=ctx.config,
            create=False,
        ) as vault:
            engine = RestoreEngine(vault, scan_id=ctx.scan_id)

            def restore(
                item: CandidateVerdict, verdict: LLMVerdict, source: ReviewProvenance | None
            ) -> RestoredVerdict:
                payload = payloads.get(item.candidate_id)
                slice_ = slices.get(item.candidate_id)
                if source is not None and payload is not None:
                    found = wider.get((item.candidate_id, source.payload_hash))
                    if found is not None:
                        payload, slice_ = found.payload, found.slice_
                    elif source.payload_hash != payload.payload_hash:
                        raise RestoreError("a verdict names a payload this scan never made")
                if payload is not None and payload.level is PrivacyLevel.L4:
                    record = records.get(item.candidate_id)
                    if record is None:
                        raise RestoreError("an L4 verdict has no fact record")
                    return restore_abstract(verdict, payload, record)
                if payload is None or slice_ is None:
                    raise RestoreError("a verdict has no payload or no slice")
                whole = verdict is item.verdict
                return engine.restore(
                    verdict,
                    payload,
                    slice_,
                    preconditions=item.exploit_preconditions if whole else (),
                    discovered=item.discovered if whole else (),
                )

            for item in verdicts:
                with guard_item(ctx, str(item.candidate_id), RESTORE_FAILED):
                    answer = _decided(restore(item, item.verdict, item.provenance), item)
                    others = [_reading(item, other, restore) for other in item.others]
                    restored.append(
                        answer.evolve(
                            others=tuple(reading for reading, _ in others),
                            other_reasons=tuple(reason for _, reason in others)
                            if answer.is_vulnerable is False
                            else (),
                        )
                    )
        _log.info("verdicts_restored", count=len(restored), requested=len(verdicts))
        ctx.artefacts.put(keys.VERDICTS_RESTORED, restored)
