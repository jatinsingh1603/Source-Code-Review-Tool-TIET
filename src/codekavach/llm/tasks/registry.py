"""The review tasks by name (E23-02)."""

from collections.abc import Callable
from typing import Final

from pydantic import BaseModel

from codekavach.llm.prompts.loader import latest_version, pinned_version
from codekavach.llm.schema.tasks import (
    AuthzAnswer,
    ClassificationRejectedError,
    ClassifyAnswer,
    DiscoverAnswer,
    ExplainAnswer,
    RemediateAnswer,
    ReviewAnswer,
    SummariseAnswer,
    classification_problem,
)
from codekavach.llm.schema.triage import ParsedAnswer
from codekavach.llm.tasks.abstract import AbstractTriageTask
from codekavach.llm.tasks.templated import WORLD_TASK, TaskScope, TemplatedTask
from codekavach.llm.tasks.triage import TriageTask


def _simple(
    name: str,
    model: type[BaseModel],
    *,
    facts_only: bool = False,
    scope: TaskScope = "candidate",
    tokens: int = 1500,
    cls: type[TemplatedTask] = TemplatedTask,
) -> Callable[[str | None], TemplatedTask]:
    def build(version: str | None = None) -> TemplatedTask:
        task = cls(name, version or latest_version(name))
        task.answer_model = model
        task.material_is_facts = facts_only
        task.scope = scope
        task.max_output_tokens_hint = tokens
        return task

    return build


class ClassifyTask(TemplatedTask):
    """Classify: the answer is refused, with a reason code, when it names a too-abstract CWE."""

    def parse_answer(self, text: str) -> ParsedAnswer:
        """The classification, or :class:`ClassificationRejectedError` naming why it is unusable.

        Raises:
            ValueError: not JSON or not schema-valid.
            ClassificationRejectedError: a pillar-level or catch-all CWE (``reason`` says which).
        """
        answer = self.parse_text(text)
        if isinstance(answer, ClassifyAnswer):
            problem = classification_problem(answer)
            if problem is not None:
                raise ClassificationRejectedError(problem)
        return ParsedAnswer(extras=answer)


def _triage(version: str | None = None) -> TemplatedTask:
    return TriageTask(version) if version else TriageTask()


def _abstract(version: str | None = None) -> TemplatedTask:
    return AbstractTriageTask(version) if version else AbstractTriageTask()


TASKS: Final[dict[str, Callable[[str | None], TemplatedTask]]] = {
    "triage": _triage,
    # Privacy level L4: one question about a fact bundle, never code (E27-02).
    "abstract_triage": _abstract,
    "explain": _simple("explain", ExplainAnswer),
    "remediate": _simple("remediate", RemediateAnswer, tokens=2500),
    # The combined review (triage + explain + remediate in one request per candidate).
    "review": _simple("review", ReviewAnswer, tokens=4000),
    "classify": _simple("classify", ClassifyAnswer, tokens=800, cls=ClassifyTask),
    "discover": _simple("discover", DiscoverAnswer, scope="hotspot", tokens=2000),
    "summarise": _simple("summarise", SummariseAnswer, facts_only=True, scope="scan"),
    # Opt-in (not in the default llm.tasks): authorisation over a pseudonymised route map.
    "authz": _simple("authz", AuthzAnswer, scope="hotspot", tokens=2000),
}


def build_task(name: str, *, version: str | None = None, few_shot_limit: int = 0) -> TemplatedTask:
    """A fresh task object for ``name``, at ``version`` (default: the task's current one).

    A pinned ``version`` (``llm.prompt_version``) selects, for each task, the newest published
    version that is not newer than the pin, because tasks gain versions independently: pinning v1
    gives every task its v1, and pinning v2 gives triage its v2 and a task with only v1 its v1.
    The shared primer (``prompts/common``) follows the same rule. Published files never change, so
    the same pin always renders the same text.

    Raises:
        KeyError: no such task.
        PromptNotFoundError: no version of the task is as old as the pin.
    """
    pin = version
    if version is not None and name in TASKS:
        version = pinned_version(name, version)
    task = TASKS[name](version)
    if pin is not None:
        task.use_primer(pinned_version(WORLD_TASK, pin))
    task.few_shot_limit = few_shot_limit
    return task
