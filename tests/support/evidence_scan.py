"""A scanned project and hand-written answers for the ``verify`` stage (issue 247).

``analysed`` runs the shipped stages up to ``aggregate`` on real files, so the candidates, the
symbol tables and the taint paths are what a scan produces. ``Analysed.check`` runs the stage on
one answer about one of the candidates.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codekavach.analysis.aggregate.stage import AggregateStage
from codekavach.analysis.rules.stage import AnalyseRulesStage
from codekavach.analysis.taint.stage import AnalyseTaintStage
from codekavach.analysis.verify.stage import VerifyStage
from codekavach.config import Settings
from codekavach.core.models import (
    Candidate,
    CodeRegion,
    CodeSlice,
    Confidence,
    Location,
    RawCode,
    SegmentRole,
    SliceSegment,
    SliceStrategy,
    new_slice_id,
)
from codekavach.core.models.check import EvidenceCheck, VerdictCheck
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.ingest.stage import IngestStage
from codekavach.parsing.stage import ParseStage
from codekavach.privacy.restore.models import (
    DroppedClaim,
    RestoredExample,
    RestoredSanitiser,
    RestoredVerdict,
    RestoreStats,
)
from tests.support.pipeline import make_run_context

NO_STATS = RestoreStats()


@dataclass
class Analysed:
    """The artefacts of a project after ``aggregate``."""

    ctx: RunContext
    root: Path

    @property
    def candidates(self) -> list[Candidate]:
        return self.ctx.artefacts.get_list(keys.CANDIDATES, Candidate)

    def candidate(self, needle: str, *, engine: str | None = None, cwe: int = 0) -> Candidate:
        """The candidate on the line that holds ``needle``."""
        for item in self.candidates:
            place = item.primary_location
            lines = (self.root / place.path).read_text(encoding="utf-8").splitlines()
            text = "\n".join(lines[place.start_line - 1 : place.end_line])
            if needle in text and engine in {None, item.engine} and (not cwe or cwe in item.cwe):
                return item
        raise AssertionError(
            f"no candidate on {needle!r}: "
            f"{[(c.engine, c.rule_id, c.primary_location.start_line) for c in self.candidates]}"
        )

    def line(self, path: str, needle: str) -> Location:
        """The line of ``path`` that holds ``needle``."""
        lines = (self.root / path).read_text(encoding="utf-8").splitlines()
        number = next(n for n, text in enumerate(lines, 1) if needle in text)
        return Location(path=path, start_line=number, end_line=number)

    def answer(
        self,
        candidate: Candidate,
        *,
        vulnerable: bool | None = False,
        cited: tuple[Location, ...] | None = None,
        sanitiser: tuple[str, Location | None] | None = None,
        example: tuple[str, str] | None = None,
        dropped: tuple[DroppedClaim, ...] = (),
    ) -> RestoredVerdict:
        """A restored answer; it cites the finding's own line unless told otherwise."""
        return RestoredVerdict(
            candidate_id=candidate.id,
            is_vulnerable=vulnerable,
            confidence=Confidence.HIGH,
            reasoning="Synthetic answer.",
            impact="",
            remediation="Bind the value.",
            cited_locations=(candidate.primary_location,) if cited is None else cited,
            sanitiser=RestoredSanitiser(name=sanitiser[0], location=sanitiser[1])
            if sanitiser
            else None,
            secure_example=RestoredExample(code=example[0], language=example[1])
            if example
            else None,
            dropped_claims=dropped,
            verdict_dropped=False,
            restore_stats=NO_STATS,
        )

    def slice_of(self, candidate: Candidate, shown: tuple[int, int] | None = None) -> CodeSlice:
        """The lines ``shown`` of the candidate's file, or all of it, as the disclosed slice."""
        path = candidate.primary_location.path
        text = (self.root / path).read_text(encoding="utf-8").rstrip("\n")
        first, last = shown or (1, text.count("\n") + 1)
        text = "\n".join(text.split("\n")[first - 1 : last])
        return CodeSlice(
            id=new_slice_id(),
            candidate_id=candidate.id,
            language=candidate.language,
            strategy=SliceStrategy.ENCLOSING_FUNCTION,
            segments=(
                SliceSegment(
                    path=path,
                    region=CodeRegion(start_line=first, end_line=first + text.count("\n")),
                    text=RawCode(text),
                    role=SegmentRole.PRIMARY,
                ),
            ),
            token_estimate=1,
        )

    def check(
        self, candidate: Candidate, *, shown: tuple[int, int] | None = None, **answer: Any
    ) -> EvidenceCheck:
        """What the stage says about one answer to someone who saw the lines ``shown``."""
        store = self.ctx.artefacts
        store.put(keys.VERDICTS_RESTORED, [self.answer(candidate, **answer)])
        store.put(keys.SLICES, [self.slice_of(candidate, shown)])
        VerifyStage().run(self.ctx.for_stage("verify"))
        (only,) = store.get_list(keys.VERDICT_CHECKS, VerdictCheck)
        assert only.candidate_id == candidate.id
        return only.check


def analysed(root: Path, files: Mapping[str, str], settings: Settings | None = None) -> Analysed:
    """``files`` written under ``root`` and analysed."""
    for path, text in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    ctx = make_run_context(settings=settings, project_root=root)
    ctx.artefacts.put(keys.TARGET, {"target": str(root)})
    for stage in (
        IngestStage(),
        ParseStage(),
        AnalyseRulesStage(),
        AnalyseTaintStage(),
        AggregateStage(),
    ):
        stage.run(ctx.for_stage(stage.name))
    return Analysed(ctx, root)
