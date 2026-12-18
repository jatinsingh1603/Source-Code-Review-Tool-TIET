"""Restoring an L4 verdict: from cited fact lines back to real file lines (E27-02).

Owning epic: E27.

An L4 payload holds no code, no pseudonym and no placeholder, so there is nothing to look up in the
vault. What the model cites is lines of the rendered fact bundle. ``restore_abstract`` maps each
cited line to the fact that line states, and the fact to the location the extractor recorded in
its ``FactIndex``: the file line that comes out is authoritative. A cited line that states no fact
(the header, the question, a number the model made up) is dropped as ``unmappable_line``. A
pseudonym-shaped word in the model's text cannot be a real one here, so the sentence that holds it
is dropped as ``unknown_pseudonym``, exactly as at L3, and a verdict whose primary assertion is
dropped keeps only the deterministic evidence (invariant I4).

A verdict that states a decision must cite at least one fact of the bundle; one that cites none is
dropped as a whole. An abstention (``is_vulnerable`` null with the missing fact kinds as context
requests) is kept as it is: it says the facts were not enough, and nothing more is ever sent.
"""

from codekavach.core.models.enums import Confidence, PrivacyLevel
from codekavach.core.models.location import Location
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import LLMVerdict
from codekavach.privacy.ir.payload import FactRecord
from codekavach.privacy.ir.render import fact_line_numbers, render_facts
from codekavach.privacy.restore.engine import AbstractScope, check_restored_text
from codekavach.privacy.restore.errors import RestoreError
from codekavach.privacy.restore.models import DroppedClaim, RestoredVerdict, RestoreStats


def _check_record(payload: SanitisedPayload, record: FactRecord) -> None:
    if payload.level is not PrivacyLevel.L4:
        raise RestoreError("only an L4 payload is restored from its facts")
    if record.candidate_id != payload.candidate_id:
        raise RestoreError("the payload and the fact record describe different candidates")
    if record.index.bundle_hash != record.bundle.bundle_hash():
        raise RestoreError("the fact index does not belong to the bundle")
    if not payload.text.expose().startswith(render_facts(record.bundle)):
        raise RestoreError("the payload was not rendered from this fact bundle")


def _cited(
    verdict: LLMVerdict, record: FactRecord, claims: list[DroppedClaim]
) -> tuple[list[Location], int]:
    """The locations of the cited facts, and how many cited lines stated a fact."""
    lines = fact_line_numbers(record.bundle)
    locations: list[Location] = []
    stated = 0
    for line in verdict.cited_lines:
        fact_id = lines.get(line)
        if fact_id is None:
            claims.append(DroppedClaim(section="cited_lines", reason="unmappable_line"))
            continue
        stated += 1
        location = record.index.location(fact_id)
        if location is not None and location not in locations:
            locations.append(location)
    return locations, stated


def restore_abstract(
    verdict: LLMVerdict, payload: SanitisedPayload, record: FactRecord
) -> RestoredVerdict:
    """Restore one L4 verdict against the fact record of its payload.

    Raises:
        RestoreError: the record does not belong to the payload, or the restored text holds a
            token or a placeholder.
    """
    _check_record(payload, record)
    scope = AbstractScope()
    reasoning, primary_dropped = scope.prose("reasoning", verdict.reasoning)
    remediation, _ = scope.prose("remediation", verdict.remediation)
    needs = scope.needs(verdict)
    locations, stated = _cited(verdict, record, scope.claims)
    unmappable = sum(1 for claim in scope.claims if claim.reason == "unmappable_line")
    stats = RestoreStats(unknown_pseudonyms=scope.unknown, unmappable_lines=unmappable)
    claims = tuple(scope.claims)
    undecided = verdict.is_vulnerable is None
    if primary_dropped or (undecided and not needs) or (not undecided and stated == 0):
        return RestoredVerdict(
            candidate_id=payload.candidate_id,
            verdict_dropped=True,
            is_vulnerable=None,
            confidence=Confidence.LOW,
            dropped_claims=claims,
            restore_stats=stats,
        )
    asked = (part for item in needs for part in (item.symbol, item.reason))
    for text in (reasoning, remediation, *asked):
        check_restored_text(text)
    return RestoredVerdict(
        candidate_id=payload.candidate_id,
        verdict_dropped=False,
        is_vulnerable=verdict.is_vulnerable,
        confidence=verdict.confidence,
        cwe=verdict.cwe,
        reasoning=reasoning,
        remediation=remediation,
        needs_context=tuple(needs),
        cited_locations=tuple(locations),
        dropped_claims=claims,
        restore_stats=stats,
    )
