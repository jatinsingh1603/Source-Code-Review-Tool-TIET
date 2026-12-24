# ADR-0038: A local model reviews what may not leave

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | privacy maintainers |
| Issue | #241 |
| Affects | amends [ADR-0010](0010-privacy-level-semantics.md); `codekavach.privacy.routing` and `codekavach.llm.routing` (new), `codekavach.privacy.stages`, `codekavach.privacy.context`, `codekavach.privacy.egress`, `codekavach.llm.stages`, `codekavach.config.models.llm`, `codekavach.server` |

## Context and problem statement

ADR-0010 lets a model inside the trust boundary review code at L0, but nothing did: every finding at L0 was withheld from every model. The strictest code therefore had the weakest review, also where the client runs a model of its own. How can such a model review what may not leave, while a hosted one reviews the rest, in one scan?

## Decision drivers

- Nothing at L0, and nothing derived from it, may reach a hosted provider.
- Declaring a provider local must not be enough: its address has to be local too.
- An outage of the local model must not become a reason to send code out.
- Without the new setting, no payload and no ledger entry may change.

## Considered options

1. Two scans with two policies, merged afterwards. Rejected: two pseudonym sets, two reports, and every finding rated twice.
2. Let the default provider be local and escalate by hand. Rejected: L0 stays without review.
3. Route each finding in the privacy layer, with one egress session per provider. Chosen.

## Decision outcome

**Settings.** `llm.local_provider` names a configured, enabled provider with trust tier `local`. `llm.routing` is `by_level` (default) or `local_first`. Both are restricted: a project file that is not trusted cannot set them. A command (`cli-bridge`) and an aggregator are refused, because where they pass a payload on cannot be checked. The transport already accepts a `local` provider only at loopback, or at a private address whose host the operator allowed, and connects to the address it checked.

**Who sees what.** `privacy/routing.py` decides from the policy decision alone:

| Finding | `by_level` | `local_first` |
|---|---|---|
| never-send, or a copy of registered code that is never sent | nobody | nobody |
| L0 | the local model only | the local model only |
| L1, L2, L3 | the default provider | the local model, then the default provider if it is left open |
| L4 | the default provider | the default provider |

A payload for an L0 finding is prepared at the strictest of L1, `privacy.min_level` (unless that is L0, which staying satisfies), the level of the `local` tier, and L4 for a copy of code that was registered as L4. It is a `SanitisedPayload` like any other: I1 and I2 hold for the local model.

**One payload per finding.** With `local_first` the payload is built once, at the stricter of the level for the local tier and the level for the default provider, and the same payload goes on. The first draft prepared it again at the hosted provider's own level. That would give one finding two line maps and two sets of stand-ins, and restoring an answer needs exactly one. The cost is that a local model does not get a wider view than the hosted one for these findings.

**Escalation.** A finding goes on when the local model answered and left it open: undecided, or an answer that is invalid, refused, cut off or too long for its context window. It does not go on when the local model did not answer, was over budget or was blocked. Nothing of the local answer goes with the finding. The local model is asked to the end before the default provider is asked anything.

**Two desks.** Each provider has its own egress session with its own guard, consent, `llm.budget`, exposure account and ledger entries. A session refuses a finding that was not released to it (`level_not_permitted`), so a mistake in the review stage cannot send one. A finding that is passed on is counted against the exposure budget of the hosted provider at that moment, and stays when there is no room.

**What stays with the default provider.** Discovery, route tables and the summary of a report. They are not findings at L0, and the summary sends counts only.

### Consequences (positive, negative, neutral)

- Positive: `privacy.level = "L0"` with a hosted default provider is a valid configuration when a local model is named; the hosted one is then asked nothing.
- Negative: `local_first` takes the time of both models one after the other.
- Negative: a finding that the local model wrongly decides is not looked at by the hosted one.
- Neutral: the limits of `llm.budget` apply to each provider, so a scan may use twice the requests.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/privacy/test_local_routing.py` runs real scans with two scripted models: L0 and never-send, the three outcomes of `local_first`, an unreachable local model, a word planted in the local model's reasoning that must not be in any hosted prompt, a review stage that is made to send an L0 finding to the hosted session, separate budgets and consent, and unchanged payloads without the setting. `tests/unit/privacy/test_egress_transport.py` covers public addresses and names that change their address. `tests/integration/server/test_server_local_review.py` runs scans on the server behind the real transport.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I1 to I3, I5 and I6 are unchanged. I4 is extended: no failure of the local model leads to a request elsewhere. A person at L0 who names no local model gets what ADR-0010 gave before.

## Links

- [ADR-0003](0003-single-egress.md), [ADR-0010](0010-privacy-level-semantics.md), [ADR-0035](0035-registered-content-is-kept-back-wherever-it-is.md)
- [Provider guide](../guide/providers.md#a-model-on-your-network-for-the-strictest-code)
