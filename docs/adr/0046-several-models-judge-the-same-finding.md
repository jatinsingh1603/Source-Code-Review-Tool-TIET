# ADR-0046: Several models judge the same finding

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | privacy maintainers |
| Issue | #247 |
| Affects | `codekavach.llm.consensus`, `codekavach.llm.stages`, `codekavach.privacy.stages`, `codekavach.privacy.context`, `codekavach.privacy.attestation`, `codekavach.config.models.llm`, reports, API and dashboard |

## Context and problem statement

`llm.consensus` asks one model several times. That shows how stable the model is, not whether another one would agree. A second model is also a second company that receives the same code. How can several models judge a finding without one of them outranking the others, and without a payload reaching a provider it was not prepared for?

## Decision drivers

- A split between two models is a result, and the auditor has to see it.
- Every model is a recipient of its own: consent, allow-list, guard, exposure and ledger apply to each.
- A payload must suit the least trusted provider that receives it.
- Without the new setting, no payload and no ledger entry may change.

## Considered options

1. Weigh the models, or let one of them break a tie. Rejected: there is no measured ground for a weight, and it hides the split.
2. One scan per model, compared afterwards. Rejected: each scan has pseudonyms of its own, and every finding would be reported twice.
3. The same payload to each model in one scan, with one egress session per provider. Chosen.

## Decision outcome

**Setting.** `llm.consensus_models` names up to three configured, enabled providers besides the selected one. It is empty by default and restricted: a project file that is not trusted cannot set it. Configuration is refused when a name is forbidden by `llm.allow_remote`, `llm.require_zero_retention` or `llm.allow_command_providers`, has no model, or is `llm.local_provider`. A name that is also the selected provider is asked once.

**One payload, at the strictest level.** The privacy layer resolves the policy for the trust tier of every recipient and prepares the finding once, at the strictest level that results. Pseudonym labels are coarse as soon as one recipient needs that.

**What the models are asked.** Each gives `llm.consensus` answers, with its own context rounds and second look. Only the selected provider writes the impact and remediation text, looks for flaws that no rule reported, reads route tables and phrases the summary. Those are not votes, so asking for them again would disclose more and decide nothing.

**What they decide together.**

| Models that answered | Outcome |
|---|---|
| at least one says vulnerable, none says not vulnerable | vulnerable |
| all say not vulnerable | not vulnerable |
| one says vulnerable and another one not vulnerable | undecided, with low confidence |
| none says vulnerable and at least one is undecided | undecided, with low confidence |

A dismissal also needs a reason that holds from every model: the evidence check ([ADR-0024](0024-answers-are-checked-against-the-code.md)) tests what each of them rests on, not only the answer that is shown, and sets the dismissal aside when one fails. The confidence is the lowest on the deciding side. `llm.consensus_tie` is about the answers of one model and does not settle a split between models. Neither the order nor the name of a model counts. A finding stays in the report whatever they say.

**When one does not answer.** The others still decide, and the finding says which model gave no answer and why. This holds for a request that the guard refused, an exposure budget without room, a missing key and an exhausted limit.

**Limits.** `llm.budget` applies to the scan: what one model used counts for the next one. The estimate before the scan is the sum over all models. The exposure budget is counted per provider.

### Consequences (positive, negative, neutral)

- Positive: a disagreement is visible in every report format, in the API and on the dashboard, with the words of each model.
- Negative: each model multiplies requests, cost and the number of parties that hold the payload. The attestation states how many providers received each payload.
- Negative: a model on the client's network is shown no more than the hosted one beside it.
- Neutral: the models are asked one after the other, so a limit that is reached cuts off the last ones on the list.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/privacy/test_consensus_models.py` runs real scans with two scripted models: contradiction and agreement, a refused and an unreachable model, mixed trust tiers, separate consent, shared limits, the attestation, and unchanged payloads without the setting. `tests/unit/llm/test_several_models.py` checks that no order and no name changes the outcome. `tests/unit/config/test_consensus_models.py` covers the refused configurations.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

All six are unchanged. Every request of every model passes the same egress session, guard and ledger as before. More parties receive a payload only when the operator names them and whoever starts the scan consents.

## Links

- [ADR-0003](0003-single-egress.md), [ADR-0010](0010-privacy-level-semantics.md), [ADR-0038](0038-a-local-model-reviews-what-may-not-leave.md)
- [Provider guide](../guide/providers.md#several-models-judging-each-finding)
