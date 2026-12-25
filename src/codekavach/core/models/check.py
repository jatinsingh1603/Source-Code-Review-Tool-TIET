"""What this machine could confirm of a model's answer (issue 247, evidence check).

Owning epic: E23. The ``verify`` stage tests what a verdict rests on against the code: the lines it
cites, the sanitiser or guard a dismissal names, and the corrected code it proposes. The results are
codes, never the model's text, so that every surface says the same thing about them and no surface
repeats an answer that did not hold.
"""

from typing import ClassVar, Final, Literal

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.ids import CandidateIdField
from codekavach.core.models.location import Location

RationaleStatus = Literal["supported", "unsupported", "not_checked"]
RationaleProblem = Literal[
    "line_not_shown",
    "sanitiser_not_found",
    "sanitiser_off_path",
    "sanitiser_wrong_kind",
    "sanitiser_unproven",
    "sanitiser_partial",
    "operation_not_shown",
    "check_failed",
]
ExampleStatus = Literal["no_longer_fires", "still_present", "not_checked"]
ExampleReason = Literal[
    "other_language",
    "not_parseable",
    "too_large",
    "own_check",
    "engine_not_available",
    "no_baseline",
    "check_failed",
]


PROBLEM_WORDS: Final[dict[RationaleProblem, str]] = {
    "line_not_shown": "it points at a line that is not in the code the model was shown",
    "sanitiser_not_found": "the check it names is not at the place it points to",
    "sanitiser_off_path": (
        "the check it names is not on the way from the untrusted value to the dangerous call"
    ),
    "sanitiser_wrong_kind": "the check it names does not protect against this kind of flaw",
    "sanitiser_unproven": (
        "nothing shows that the check it names makes the value safe or rejects a bad one"
    ),
    "sanitiser_partial": (
        "the check it names covers one value, and another one from outside gets to the same call "
        "without a check"
    ),
    "operation_not_shown": (
        "the flaw is something missing, and the model was not shown every step of the function "
        "that goes on without it"
    ),
    "check_failed": "it could not be checked because of an error",
}
EXAMPLE_REASON_WORDS: Final[dict[ExampleReason, str]] = {
    "other_language": "it is not in the language of the file",
    "not_parseable": "it is not complete code on its own",
    "too_large": "it is too large or too slow to analyse",
    "own_check": "it relies on a check, a function or a way to call that the rule cannot judge",
    "engine_not_available": "the engine that reported the finding cannot run on a piece of code",
    "no_baseline": "the rule does not fire on the original function either when it is cut out",
    "check_failed": "the check ended with an error",
}


class EvidenceCheck(KavachModel):
    """The result of checking one review of one finding on this machine."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    rationale: RationaleStatus = Field(
        default="not_checked",
        description=(
            "Whether what the answer rests on was found in the code: the lines it cites and the "
            "sanitiser or guard a dismissal names."
        ),
    )
    problem: RationaleProblem | None = Field(
        default=None, description="Why the rationale is not supported."
    )
    dismissal_set_aside: bool = Field(
        default=False,
        description=(
            "The model called the finding not vulnerable, and that was set aside because its "
            "rationale did not hold: the finding keeps its rank and needs a person to decide."
        ),
    )
    sanitiser: str = Field(
        default="", max_length=512, description="The sanitiser or guard the dismissal names."
    )
    sanitiser_location: Location | None = Field(
        default=None,
        description=(
            "Where the named sanitiser or guard is; with operation_not_shown, the first step of "
            "the function that the model was not shown."
        ),
    )
    example: ExampleStatus | None = Field(
        default=None,
        description=(
            "What the rule that reported the finding says about the corrected code of the answer; "
            "null when there was none. It is not a proof that the correction is right."
        ),
    )
    example_reason: ExampleReason | None = Field(
        default=None, description="Why the corrected code could not be checked."
    )
    discoveries_dropped: int = Field(
        default=0,
        ge=0,
        description="Issues the answer suggested besides that name no line or name it was shown.",
    )

    @property
    def rationale_text(self) -> str:
        """What a reader is told about the rationale; empty when nothing could be checked."""
        if self.problem is not None and self.rationale == "unsupported":
            why = PROBLEM_WORDS[self.problem]
            if self.dismissal_set_aside:
                return (
                    f"Needs review: the model called this not vulnerable, but {why}. The finding "
                    "keeps its rank"
                )
            return f"Rationale not supported: {why}"
        if self.rationale == "supported" and self.sanitiser:
            return (
                "The check the model names is on the path, and it is made for this kind of flaw or "
                "can reject a value"
            )
        if self.rationale == "supported":
            return "The lines the model cites are in the code it was shown"
        return ""

    @property
    def example_text(self) -> str:
        """What a reader is told about the corrected code; empty when there was none."""
        if self.example == "no_longer_fires":
            return "the same rule no longer fires on this example"
        if self.example == "still_present":
            return "the same flaw is still present"
        if self.example == "not_checked":
            why = EXAMPLE_REASON_WORDS.get(self.example_reason) if self.example_reason else None
            return f"could not be checked: {why}" if why else "could not be checked"
        return ""


class VerdictCheck(KavachModel):
    """The check of the review of one candidate (artefact ``verdicts.checks``)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    candidate_id: CandidateIdField
    check: EvidenceCheck


__all__ = [
    "EvidenceCheck",
    "ExampleReason",
    "ExampleStatus",
    "RationaleProblem",
    "RationaleStatus",
    "VerdictCheck",
]
