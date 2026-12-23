# ADR-0017: Provider terms are data, and an intermediary is a processor

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | LLM layer owner |
| Issue | #241 (E22-01) |
| Affects | `data/llm/providers.yaml`, `codekavach.config.provider_terms`, `llm.provider_terms_file`, trust tiers |

## Context and problem statement

Every hosted provider was described with one sentence: check the vendor's terms. A client who must decide where code may go needs to know who receives a payload, for how long it is kept, whether it is used for training and what a zero-retention programme leaves out. The `agentrouter` preset has the kind `openai`, so it was described like OpenAI, although a gateway sees every payload in addition to the vendor of the model.

## Decision drivers

- A statement about a third party's terms must be true, dated and traceable to a page.
- Terms change without a release of CodeKavach, and contracts differ from the public page.
- The kind of a provider is a wire format. It says nothing about who runs the endpoint.

## Decision outcome

1. The facts are data in `data/llm/providers.yaml`: one entry per kind and per preset, with the page and the day it was read. A fact without a day is refused by the loader. Where nobody has read a page, the text says "terms not verified".
2. An entry is matched by **host**. A kind whose entry names hosts is not used for another host.
3. An intermediary is named as an additional data processor wherever a provider is described: the listing, the consent question, the dashboard, the attestation and the report.
4. An intermediary is in the `public` trust tier unless the operator writes `trust_tier`. For LiteLLM this changes the default: a proxy at `127.0.0.1` was local by its address and is not any more, because the address says nothing about the models behind it.
5. The operator can replace entries with `llm.provider_terms_file`. The setting is restricted, so a scanned repository cannot describe a provider as harmless. The file changes wording only; `zero_retention` and `trust_tier` stay the settings that permit something.

6. OpenRouter lets a request exclude companies that keep or train on it. Requests to `openrouter.ai` carry `provider.data_collection = "deny"` ([OpenRouter documentation](https://openrouter.ai/docs/guides/routing/provider-selection)), and `provider.zdr = true` when the provider is declared `zero_retention`. If no company is left, OpenRouter refuses the request; an operator who accepts that a model's host keeps requests writes `options.data_collection = "allow"`.

7. Every ledger entry records the ground for what is known about retention (`retention_basis`: `local`, `own_server`, `declared`, `vendor_terms` or `unverified`), so a later change of the configuration or of the terms data does not change what an auditor reads about an earlier request. This is version 3 of the ledger entry; older entries keep their version and their hashes.

### Consequences (positive, negative, neutral)

- Positive: a consent is given for a named recipient with known terms, and the attestation records who received payloads.
- Negative: the entries age. Each shows its day, and the reference page lists them in one table for review before a release.
- Negative: an existing LiteLLM configuration at a loopback address without `trust_tier` is refused with CK-CFG-034 until the tier is written; the message says how.
- Neutral: AgentRouter's page was not read, so its entry holds no facts about retention or training.
