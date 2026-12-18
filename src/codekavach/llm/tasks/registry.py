"""The review tasks by name (E23-02)."""

from collections.abc import Callable
from typing import Final

from pydantic import BaseModel

from codekavach.llm.prompts.loader import latest_version, pinned_version
from codekavach.llm.schema.tasks import (
    ClassifyAnswer,
    DiscoverAnswer,
    ExplainAnswer,
    RemediateAnswer,
    ReviewAnswer,
    SummariseAnswer,
)
from codekavach.llm.tasks.abstract import AbstractTriageTask
from codekavach.llm.tasks.templated import TemplatedTask
from codekavach.llm.tasks.triage import TriageTask


def _simple(
    name: str, model: type[BaseModel], *, facts_only: bool = False
) -> Callable[[str | None], TemplatedTask]:
    def build(version: str | None = None) -> TemplatedTask:
        task = TemplatedTask(name, version or latest_version(name))
        task.answer_model = model
        task.material_is_facts = facts_only
        return task

    return build


def _triage(version: str | None = None) -> TemplatedTask:
    return TriageTask(version) if version else TriageTask()


def _abstract(version: str | None = None) -> TemplatedTask:
    return AbstractTriageTask(version) if version else AbstractTriageTask()


TASKS: Final[dict[str, Callable[[str | None], TemplatedTask]]] = {
    "triage": _triage,
    # Privacy level L4: one question about a fact bundle, never code (E27-02).
    "abstract_triage": _abstract,
    "explain": _simple("explain", ExplainAnswer),
    "remediate": _simple("remediate", RemediateAnswer),
    # The combined review (triage + explain + remediate in one request per candidate).
    "review": _simple("review", ReviewAnswer),
    "classify": _simple("classify", ClassifyAnswer),
    "discover": _simple("discover", DiscoverAnswer),
    "summarise": _simple("summarise", SummariseAnswer, facts_only=True),
}


def build_task(name: str, *, version: str | None = None, few_shot_limit: int = 0) -> TemplatedTask:
    """A fresh task object for ``name``, at ``version`` (default: the task's current one).

    A pinned ``version`` (``llm.prompt_version``) selects, for each task, the newest published
    version that is not newer than the pin, because tasks gain versions independently: pinning v1
    gives every task its v1, and pinning v2 gives triage its v2 and a task with only v1 its v1.
    Published files never change, so the same pin always renders the same text.

    Raises:
        KeyError: no such task.
        PromptNotFoundError: no version of the task is as old as the pin.
    """
    if version is not None and name in TASKS:
        version = pinned_version(name, version)
    task = TASKS[name](version)
    task.few_shot_limit = few_shot_limit
    return task
