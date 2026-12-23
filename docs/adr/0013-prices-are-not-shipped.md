# ADR-0013: Prices are not shipped

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-23 |
| Deciders | Project lead, LLM layer owner |
| Issue | #243 (E22-03) |
| Affects | `codekavach.llm.budget`, `codekavach.config`, CK-CFG-080 |

## Context and problem statement

`llm.budget.max_cost_usd` and `max_cost_usd_per_day` limit what a scan may cost. A cost needs a price per token, and vendors publish theirs. Should CodeKavach carry a table of model prices, so that a cost limit works without further configuration?

Before this record a cost limit without prices was accepted and did nothing, which is the worst of the possible answers: the operator believes that spending is capped.

## Decision drivers

- A limit that is configured must be applied, or the operator must be told that it is not.
- CodeKavach runs offline (I1): it cannot look prices up, so a table would be as old as the installed release.
- What a client pays differs from the list price: contracts, regions, gateways, batch and long-context rates.
- The same model name can be served by several vendors at different prices.

## Considered options

1. Ship a price table and update it with each release.
2. Fetch prices at run time.
3. Ask the operator for the two prices of the provider, and warn when a cost limit is set without them.

## Decision outcome

Option 3. A provider entry has two typed fields, `price_input_per_mtok` and `price_output_per_mtok`, in US dollars per million tokens. Both are needed; with one of them missing, the cost is reported as unknown.

A cost limit whose selected provider has no prices is the warning CK-CFG-080. `codekavach config validate` lists it, and `codekavach scan` prints it before anything is sent. It is a warning and not an error because a shared configuration or an organisation policy may set the limit for providers of which only some have a price; `config validate --strict` turns it into a failure.

Option 1 was rejected because a stale price makes the limit wrong without a sign of it, which is the defect this record removes. Option 2 was rejected because it adds an outbound destination that exists only for convenience (ADR-0003).

### Consequences (positive, negative, neutral)

- Positive: a figure in dollars comes from a number the operator entered, so it can be checked against their contract.
- Positive: nothing in the release goes out of date when a vendor changes a price.
- Negative: a cost limit needs two more lines of configuration. The hint of CK-CFG-080 names them.
- Neutral: `max_requests` and the token limits need no price and work on their own.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `tests/unit/config/test_validate.py` checks the warning, its keys and the cases in which it stays silent.
- `tests/integration/cli/test_scan_llm_lifecycle.py` checks that a scan prints it.
- `tests/unit/llm/test_budget.py` checks that a cost is unknown without both prices.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. No request is added, and I1 is kept as it is by not fetching prices.

## Links

- [Provider guide, prices and limits](../guide/providers.md#prices-and-limits)
- [ADR-0003: single egress](0003-single-egress.md)
