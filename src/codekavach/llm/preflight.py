"""The pre-flight estimate: how many requests a scan plans, and how large they are (E22-03).

Owning epic: E22.

The estimate is made from the payloads the privacy stage prepared, before the first request goes,
and contacts nothing. It counts what the settings can ask for: one combined review or one triage
request per candidate, one more for each consensus sample, the second look and the follow-up tasks
for every candidate they may run for, the functions discovery looks at and the checks of what is
suggested there (a second look runs only for an answer that needs one, a follow-up only for a
finding the model confirms and a check only for an issue it names, so this is an upper figure), and
the executive summary when the report asks a model for it. Not counted are retries, context rounds,
answers served from the cache and the hidden reasoning of a model, which is billed as output.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from codekavach.config import Settings
from codekavach.config.models.llm import BudgetSettings, ProviderSettings, VerifyMode
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.payload import SanitisedPayload
from codekavach.llm.budget import Estimate, PlannedCalls, estimate_scan
from codekavach.llm.providers.request import RequestSettings
from codekavach.llm.review import (
    AUTHZ_CWES,
    AUTHZ_TASK,
    COMBINED_TASK,
    DISCOVER_TASK,
    DISCOVERY_STRATEGY,
    MAX_DISCOVERED,
    SECOND_LOOK,
    TRIAGE_TASK,
    TaskQuota,
    task_shares,
)
from codekavach.llm.tasks import build_task
from codekavach.llm.tasks.abstract import TASK_NAME as ABSTRACT_TASK
from codekavach.llm.tasks.templated import TemplatedTask

PRIOR_ANSWER_BYTES: Final = 2000  # an earlier answer quoted in a follow-up prompt
SUMMARY_FACTS_BYTES: Final = 2000  # the counts and names the executive summary is written from
ENRICHMENT: Final = ("explain", "remediate")


@dataclass(frozen=True, slots=True)
class Preflight:
    """The estimate of a scan and the first limit of ``llm.budget`` it would reach."""

    estimate: Estimate
    limit: str | None


def first_limit(estimate: Estimate, limits: BudgetSettings) -> str | None:
    """The first key of ``llm.budget`` that ``estimate`` would pass, or ``None``."""
    cost = estimate.cost_usd
    for name, limit, wanted in (
        ("max_requests", limits.max_requests, estimate.requests),
        ("max_total_input_tokens", limits.max_total_input_tokens, estimate.input_tokens),
        ("max_total_output_tokens", limits.max_total_output_tokens, estimate.output_tokens),
        ("max_cost_usd", limits.max_cost_usd, cost),
        ("max_cost_usd_per_day", limits.max_cost_usd_per_day, cost),
    ):
        if limit is not None and wanted is not None and wanted > limit:
            return name
    return None


def preflight(
    payloads: Sequence[SanitisedPayload],
    settings: Settings,
    provider: ProviderSettings,
    discovery: Sequence[SanitisedPayload] = (),
    routes: Sequence[SanitisedPayload] = (),
    *,
    token_ratio: float | None = None,
    votes_only: bool = False,
) -> Preflight:
    """The estimate for reviewing ``payloads`` with ``provider`` under ``settings``.

    ``discovery`` are the functions no rule flagged: one request each, and with
    ``llm.discovery_verify`` as many checks of what the model suggests as the setting allows.
    ``routes`` are the tables of routers with unclear routes, one request each.
    ``votes_only`` is for one of ``llm.consensus_models``, which judges and writes nothing else.
    ``token_ratio`` is what an earlier scan measured of this model's token count.
    """
    llm = settings.llm
    room = RequestSettings.resolve(provider, llm).max_output_tokens
    enabled = set() if votes_only else {task.value for task in llm.tasks}
    code = [each for each in payloads if each.level is not PrivacyLevel.L4]
    abstract = [each for each in payloads if each.level is PrivacyLevel.L4]
    combined = llm.combined_review(provider) and not votes_only
    quota = TaskQuota(task_shares(llm), len(payloads))

    def task_of(name: str) -> TemplatedTask:
        examples = llm.few_shot_examples if llm.few_shot else 0
        return build_task(name, version=llm.prompt_version, few_shot_limit=examples)

    def calls(name: str, chosen: Sequence[SanitisedPayload], extra: int = 0) -> PlannedCalls:
        task = task_of(name)
        sizes = tuple(task.prompt_size(payload) + extra for payload in chosen)
        return PlannedCalls(sizes, min(task.max_output_tokens_hint, room))

    planned: list[PlannedCalls] = []
    for name, chosen in (
        (COMBINED_TASK if combined else TRIAGE_TASK, code),
        (ABSTRACT_TASK, abstract),
    ):
        if chosen:
            planned.extend([calls(name, chosen)] * llm.consensus)
        if llm.verify is VerifyMode.AUTO:
            again = [each for each in chosen if quota.take(SECOND_LOOK)]
            planned.extend([calls(name, again)] if again else [])

    # the combined answer already holds the impact and the fix, but not the classification
    follow_ups = {name: [] if combined else code for name in ENRICHMENT}
    follow_ups["classify"] = code
    follow_ups["discover"] = [
        each for each in code if each.facts and each.facts.strategy == DISCOVERY_STRATEGY
    ]
    follow_ups[AUTHZ_TASK] = [
        each for each in code if each.facts and AUTHZ_CWES.intersection(each.facts.cwe)
    ]
    for name, wanted in follow_ups.items():
        if name in enabled and (chosen := [each for each in wanted if quota.take(name)]):
            planned.append(calls(name, chosen, PRIOR_ANSWER_BYTES))
    if discovery:
        planned.append(calls(DISCOVER_TASK, discovery))
        if llm.discovery_verify:
            most = min(llm.discovery_limit, MAX_DISCOVERED * len(discovery))
            largest = sorted(discovery, key=lambda each: len(each.text), reverse=True)
            checks = [largest[number % len(largest)] for number in range(most)]
            planned.append(calls(TRIAGE_TASK, checks))
    if routes:
        planned.append(calls(AUTHZ_TASK, routes))
    if settings.reporting.narrative.mode == "llm_assisted" and not votes_only:
        summarise = task_of("summarise")
        size = len(summarise.rubric_text()) + SUMMARY_FACTS_BYTES
        planned.append(PlannedCalls((size,), min(summarise.max_output_tokens_hint, room)))
    estimate = estimate_scan(planned, provider, token_ratio)
    return Preflight(estimate, first_limit(estimate, llm.budget))
