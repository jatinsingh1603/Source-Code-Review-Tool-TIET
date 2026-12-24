"""``VerifyStage``: from ``verdicts.restored`` to ``verdicts.checks`` (issue 247, ADR-0024).

Owning epic: E23. Runs between ``restore`` and ``rate`` and looks at every usable answer with
``evidence.py`` and ``example.py``. It changes no verdict: it publishes what it found, and the rate
stage decides with it. A dismissal whose rationale does not hold is set aside there, so the finding
keeps the rank its deterministic evidence gives it and asks for a person.

Everything happens on this machine and in memory. The stage opens no connection, adds nothing to
the ledger, gives nothing back to the model, writes no file and keeps no example text: the artefact
holds codes, the name a dismissal gives and its location.

Category ``VERIFY`` degrades. When one answer cannot be checked because of an error, a dismissal is
set aside all the same (``check_failed``): an error must not be a way to rank a finding lower.
"""

from collections.abc import Iterable
from typing import Final

from codekavach.analysis.verify.code import ScanCode
from codekavach.analysis.verify.evidence import Rationale, Shown, check_rationale
from codekavach.analysis.verify.example import ExampleChecker, ExampleResult
from codekavach.core.log import get_logger
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.check import EvidenceCheck, VerdictCheck
from codekavach.core.models.slice import CodeSlice
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.items import guard_extra, guard_item
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.base import ArtefactTypeError
from codekavach.privacy.restore.models import RestoredVerdict

VERIFY_FAILED: Final = "verify_failed"
_log = get_logger("codekavach.analysis.verify")


def _slices(ctx: RunContext, key: str) -> Iterable[CodeSlice]:
    """The slices under ``key``; they hold raw code, so the store may keep them in memory only."""
    if not ctx.artefacts.has(key):
        return ()
    try:
        return ctx.artefacts.get_list(key, CodeSlice)
    except ArtefactTypeError:
        value = ctx.artefacts.get_object(key)
        if not isinstance(value, (list, tuple)):
            return ()
        return [item for item in value if isinstance(item, CodeSlice)]


def _shown(ctx: RunContext) -> dict[str, dict[str, set[int]]]:
    """For each candidate the lines of each file that some request about it disclosed.

    When this fails, no line counts as shown: a dismissal that names no line then finds no support,
    which is the safe direction.
    """
    found: dict[str, dict[str, set[int]]] = {}
    for key in (keys.SLICES, keys.EXPANDED_SLICES):
        for item in _slices(ctx, key):
            files = found.setdefault(str(item.candidate_id), {})
            for segment in item.segments:
                lines = range(segment.region.start_line, segment.region.end_line + 1)
                files.setdefault(segment.path, set()).update(lines)
    return found


def _verdicts(ctx: RunContext) -> list[RestoredVerdict]:
    if not ctx.artefacts.has(keys.VERDICTS_RESTORED):
        return []
    try:
        items = ctx.artefacts.get_list(keys.VERDICTS_RESTORED, RestoredVerdict)
    except ArtefactTypeError:
        value = ctx.artefacts.get_object(keys.VERDICTS_RESTORED)
        if not isinstance(value, (list, tuple)):
            return []
        items = [item for item in value if isinstance(item, RestoredVerdict)]
    return [item for item in items if not item.verdict_dropped]


def _result(
    verdict: RestoredVerdict, rationale: Rationale, example: ExampleResult | None
) -> EvidenceCheck:
    return EvidenceCheck(
        rationale=rationale.status,
        problem=rationale.problem,
        dismissal_set_aside=verdict.is_vulnerable is False and rationale.status == "unsupported",
        sanitiser=rationale.sanitiser,
        sanitiser_location=rationale.location,
        example=example.status if example is not None else None,
        example_reason=example.reason if example is not None else None,
        discoveries_dropped=len(
            [claim for claim in verdict.dropped_claims if claim.section == "discovered"]
        ),
    )


def _weakest(
    verdict: RestoredVerdict, candidate: Candidate, shown: Shown, code: ScanCode
) -> Rationale:
    """The check of ``verdict``, or of the first other model whose dismissal does not hold.

    With ``llm.consensus_models`` a dismissal needs every model that answered. One whose reason
    does not hold is not among them, whichever answer is shown.
    """
    found = check_rationale(verdict, candidate, shown, code)
    for reason in verdict.other_reasons if verdict.is_vulnerable is False else ():
        if found.status == "unsupported":
            break
        if reason.verdict_dropped:
            return Rationale("unsupported", "line_not_shown")
        other = verdict.evolve(
            cited_locations=reason.cited_locations,
            sanitiser=reason.sanitiser,
            dropped_claims=reason.dropped_claims,
        )
        result = check_rationale(other, candidate, shown, code)
        if result.status == "unsupported":
            return result
    return found


class VerifyStage:
    """Checks what every restored answer rests on, and the code it proposes."""

    name = "verify"
    version = "3"  # 3: a guard has to say what the value is; examples are looked at harder
    requires = frozenset({keys.CANDIDATES})
    optional_requires = frozenset(
        {
            keys.VERDICTS_RESTORED,
            keys.FILES,
            keys.SYMBOLS,
            keys.AST,
            keys.SLICES,
            keys.EXPANDED_SLICES,
        }
    )
    provides = frozenset({keys.VERDICT_CHECKS})
    category = StageCategory.VERIFY

    def run(self, ctx: RunContext) -> None:
        """Publish one check per usable answer; an answer that cannot be checked says so."""
        verdicts = _verdicts(ctx)
        candidates = {str(c.id): c for c in ctx.artefacts.get_list(keys.CANDIDATES, Candidate)}
        checks: list[VerdictCheck] = []
        code = ScanCode(ctx)
        examples = ExampleChecker(code, ctx.config)
        shown: dict[str, dict[str, set[int]]] = {}
        with guard_extra(lambda: _log.warning("verify_slices_unavailable")):
            shown = _shown(ctx)
        for verdict in verdicts:
            ctx.check_cancelled()
            candidate = candidates.get(str(verdict.candidate_id))
            if candidate is None:
                continue
            files = {
                path: frozenset(lines)
                for path, lines in shown.get(str(verdict.candidate_id), {}).items()
            }
            check = self._check(ctx, verdict, candidate, files, code, examples)
            checks.append(VerdictCheck(candidate_id=verdict.candidate_id, check=check))
        _log.info(
            "verdicts_checked",
            count=len(checks),
            set_aside=sum(item.check.dismissal_set_aside for item in checks),
            examples_hidden=sum(item.check.example == "still_present" for item in checks),
        )
        ctx.artefacts.put(keys.VERDICT_CHECKS, checks)

    @staticmethod
    def _check(  # noqa: PLR0917 - the pieces of one answer
        ctx: RunContext,
        verdict: RestoredVerdict,
        candidate: Candidate,
        shown: Shown,
        code: ScanCode,
        examples: ExampleChecker,
    ) -> EvidenceCheck:
        item = str(candidate.id)
        rationale = Rationale(
            "unsupported" if verdict.is_vulnerable is False else "not_checked", "check_failed"
        )
        with guard_item(ctx, item, VERIFY_FAILED):
            rationale = _weakest(verdict, candidate, shown, code)
        example = None
        if verdict.secure_example is not None:
            example = ExampleResult("not_checked", "check_failed")
            with guard_item(ctx, item, VERIFY_FAILED):
                example = examples.check(verdict.secure_example, candidate)
        return _result(verdict, rationale, example)


__all__ = ["VERIFY_FAILED", "VerifyStage"]
