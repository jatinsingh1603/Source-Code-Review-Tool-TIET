"""The L4 abstract triage task: one closed question about a fact bundle (E27-02).

Owning epic: E27.

At privacy level L4 the payload is a bundle of closed-vocabulary facts followed by one question
from a fixed set, both written by the privacy layer; no code line leaves. This task puts that text
after the delimiter, behind a rubric that is the same for every request (so a provider may cache
the rubric and never the client's facts), and asks for an ``AbstractVerdict`` that cites fact
identifiers. ``verdict_of`` turns the answer into the shared ``LLMVerdict``: cited facts become
the payload lines that state them, and an abstention stays an abstention.

The task is chosen by the review stage for an L4 payload and for no other; an L4 payload is never
sent with a code-oriented prompt, and the context loop and the explain and remediate calls are not
run for it, because each would ask for more than the level allows.
"""

from typing import Final

from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import LLMVerdict
from codekavach.llm.schema.abstract import AbstractVerdict, to_verdict
from codekavach.llm.schema.problems import AnswerInvalid, Problem
from codekavach.llm.tasks.templated import TemplatedTask

TASK_NAME: Final = "abstract_triage"
PROMPT_VERSION: Final = "v2"
_NO_FACT: Final = Problem(("cited_facts",), "must name at least one of the facts stated above")


class AbstractTriageTask(TemplatedTask):
    """Renders the L4 prompt and reads its answer."""

    def __init__(self, version: str = PROMPT_VERSION) -> None:
        super().__init__(TASK_NAME, version)
        self.answer_model = AbstractVerdict
        self.material_is_facts = True

    def verdict_of(self, text: str, payload: SanitisedPayload) -> tuple[LLMVerdict, int, bool]:
        """``(verdict, dropped citations, abstained)`` for the model's JSON ``text``.

        Raises:
            AnswerInvalid: not JSON, not schema-valid, or every citation names no stated fact.
        """
        answer = self.parse_text(text)
        if not isinstance(answer, AbstractVerdict):  # pragma: no cover - answer_model is fixed
            raise ValueError("answer_violates_schema")
        verdict, dropped = to_verdict(answer, self.stated_fact_lines(payload))
        if not answer.abstained and not verdict.cited_lines:
            raise AnswerInvalid("answer_cites_no_stated_fact", (_NO_FACT,))
        return verdict, dropped, answer.abstained
