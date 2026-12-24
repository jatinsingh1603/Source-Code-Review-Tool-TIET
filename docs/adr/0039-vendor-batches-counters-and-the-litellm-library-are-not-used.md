# ADR-0039: Vendor batches, vendor token counters and the LiteLLM library are not used

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | provider maintainers |
| Issue | #243 |
| Affects | `codekavach.llm`, `codekavach.core.store.usage`; invariants unchanged |

## Context and problem statement

Three ways to save money or work are common for model clients: hand many requests to a vendor's batch service, ask a tokeniser for exact token counts, and let the LiteLLM library talk to the vendors. The lists of providers even had a column for batches that no adapter could fill. Which of them does CodeKavach offer?

## Decision drivers

- One egress path: every request is searched, written to the ledger and sent by the same code (I1, I6).
- What a vendor keeps, and for how long, is as short as the vendor allows.
- An estimate must not cost a disclosure, and the product runs without a network.

## Considered options

1. Build all three behind settings that are off by default.
2. Offer none of them and say so; get the savings from a prompt cache that holds public text only and from what the vendor's own answers say.

Chosen: option 2.

## Decision outcome

**No batch jobs.** A batch is stored at the vendor until it is collected, for up to a day or longer, and vendors leave batch services out of zero retention. A request in it cannot be stopped once a canary has leaked or a limit is reached, and an answer cannot ask for more context. The capability `batch` is gone from the adapters and from every list.

**A prompt cache for the public part.** For the Anthropic API the breakpoint stands behind the rubric, so the part the vendor keeps in memory holds no client text. A server of the organisation can be given a salt (`options.cache_salt`), so that its prefix cache is not shared between projects. The salt lasts as long as the pseudonyms do: one scan, or the project with `privacy.pseudonym.link_mode = "per_engagement"`. A salt that outlived the names would let the server link scans that the setting keeps apart.

**Tokens are measured, not looked up.** Exact counting needs the vocabulary of each model. Some vendors publish none, the others load it over the network, and an endpoint that counts would receive the code. Before the first scan the count follows from the size of the text and is marked as approximate. Each scan compares its requests with the input tokens the provider reported and keeps the ratio per provider and model for the next estimate. The limits still reserve the higher figure from the size of the request, so a measured ratio never lets a request pass a limit.

**LiteLLM as a proxy only.** Kind `litellm` speaks to a LiteLLM proxy that the organisation runs. The library is no dependency: it opens its own connections to many hosts, which ADR-0003 excludes.

### Consequences (positive, negative, neutral)

- Positive: one path, one ledger, and an estimate that becomes accurate for every model, also for one behind a gateway.
- Negative: the discount for batches is not available, and the first estimate for a model stays rough.
- Neutral: a large scan can still be run at night with `codekavach scan`.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/unit/llm/test_prompt_cache.py` checks that nothing in front of the breakpoint depends on the payload. `tests/unit/llm/test_token_estimate.py` checks the measured ratio. The import contracts forbid a second HTTP client.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The cached part is public text of this repository. The salt is a one-way value, is sent only to a server whose trust tier is `local` or `private`, and tells that server no more than the pseudonyms already do.

## Links

- [ADR-0003](0003-single-egress.md): single egress
- [ADR-0013](0013-prices-are-not-shipped.md): prices are not shipped
