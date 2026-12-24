# LLM providers

<!-- Written by `uv run python -m codekavach.llm.providers.docgen`; do not edit. -->

Every provider kind CodeKavach knows, the wire format its adapter speaks, and how far it has been verified. Adapters build requests and parse answers only; every request leaves through the egress guard, the ledger and the single transport (invariant I1).

| kind | name | wire format | local | key | structured output | verification |
|------|------|-------------|-------|-----|-------------------|--------------|
| `anthropic` | Anthropic | anthropic-messages | no | yes | json_schema, tool, forced_tool, prompt | verified offline (request building and recorded envelopes) |
| `azure-openai` | Azure OpenAI | openai-chat | no | yes | json_schema, json_object, prompt | verified offline (request building and recorded envelopes) |
| `bedrock` | AWS Bedrock | bedrock-converse | no | yes | json_schema, tool, forced_tool, prompt | verified offline (request building and recorded envelopes) |
| `cli-bridge` | Command line bridge | subprocess | no | no | prompt | verified offline (request building and recorded envelopes) |
| `gemini` | Google Gemini | gemini-generate-content | no | yes | json_schema, json_object, prompt | verified offline (request building and recorded envelopes) |
| `litellm` | LiteLLM proxy | openai-chat | no | no | json_schema, json_object, prompt | verified offline (request building and recorded envelopes) |
| `mock` | Mock (offline) | none | yes | no | json_schema | verified offline (request building and recorded envelopes) |
| `ollama` | Ollama (native) | ollama-chat | yes | no | json_schema, json_object, prompt | verified offline (request building and recorded envelopes) |
| `openai` | OpenAI | openai-responses | no | yes | json_schema, json_object, prompt | verified against a live endpoint |
| `openai-compatible` | OpenAI-compatible server | openai-chat | no | no | json_schema, json_object, prompt | verified offline (request building and recorded envelopes) |
| `replay` | Replay (recorded) | none | yes | no | json_schema | verified offline (request building and recorded envelopes) |
| `vertex` | Google Vertex AI | gemini-generate-content | no | yes | json_schema, json_object, prompt | verified offline (request building and recorded envelopes) |
| `xai` | xAI | openai-chat | no | yes | json_schema, json_object, prompt | verified offline (request building and recorded envelopes) |

## Retention, training and processors

What each provider's own page said on the day it was read. It is not a contract: check yours. "unknown" means that nobody has read a page, so the terms are not verified. An intermediary passes payloads on to the vendor of the model and is an additional data processor. `llm.provider_terms_file` replaces entries with your own.

| provider | operator | intermediary | days kept | trains | zero retention | read |
|----------|----------|--------------|-----------|--------|----------------|------|
| kind `anthropic` | Anthropic | no | 30 | no | agreement | [2026-12-24](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention) |
| kind `azure-openai` | Microsoft | no | depends | no | agreement | [2026-12-24](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy) |
| kind `bedrock` | Amazon Web Services | no | depends | unknown | self-service | [2026-12-24](https://docs.aws.amazon.com/bedrock/latest/userguide/data-retention.html) |
| kind `gemini` | Google | no | depends | depends | not-found | [2026-12-24](https://ai.google.dev/gemini-api/terms) |
| kind `litellm` | whoever runs the LiteLLM proxy | yes | unknown | unknown | unknown | not read |
| kind `openai` | OpenAI | no | 30 | no | agreement | [2026-12-24](https://developers.openai.com/api/docs/guides/your-data) |
| kind `vertex` | Google Cloud | no | depends | no | depends | [2026-12-24](https://docs.cloud.google.com/gemini-enterprise-agent-platform/resources/zero-data-retention) |
| kind `xai` | xAI | no | 30 | no | self-service | [2026-12-24](https://docs.x.ai/developers/faq/security) |
| preset `agentrouter_claude` | AgentRouter | yes | unknown | unknown | unknown | not read |
| preset `agentrouter_codex` | AgentRouter | yes | unknown | unknown | unknown | not read |
| preset `agentrouter` | AgentRouter | yes | unknown | unknown | unknown | not read |
| preset `openrouter` | OpenRouter | yes | depends | depends | self-service | [2026-12-24](https://openrouter.ai/docs/guides/privacy/provider-logging) |

- kind `anthropic`: zero retention leaves out Claude Opus 5.6, Claude Fable 5 to 5.2 and Claude Mythos 5 to 5.2, unless your organisation qualifies.
- kind `anthropic`: zero retention leaves out content flagged as a violation of the usage policy, kept for up to 2 years.
- kind `azure-openai`: zero retention leaves out models first offered on or after 15 January 2027, for which modified abuse monitoring ends.
- kind `azure-openai`: Prompts and answers that abuse monitoring flags may be stored for human review; the page does not state for how long.
- kind `bedrock`: zero retention leaves out models that require retention, such as Claude Opus 5.6, which keep up to 30 days unless your account is approved.
- kind `bedrock`: Retention follows the data retention mode of the account and the model; mode none keeps nothing. Content is not shared with the vendor of the model.
- kind `gemini`: On the unpaid service Google uses requests and answers to improve its products and people may read them, so use a paid key; the paid service logs them for a limited time that the page does not state.
- kind `litellm`: What the models behind the proxy keep is decided by their vendors.
- kind `openai`: zero retention leaves out endpoints that keep state, such as files, conversations and fine-tuning.
- kind `vertex`: zero retention leaves out partner models, which follow the programme of their vendor.
- kind `vertex`: Caches are kept for up to 24 hours, and Google may log prompts to detect abuse. Some partner models, such as Claude Opus 5.6, keep requests for up to 30 days.
- kind `xai`: zero retention leaves out the batch, files and collections APIs and deferred completions, which are then unavailable.
- preset `agentrouter_claude`: The gateway answers only the clients on its own list and names itself for individual developers: read its terms, and ask it for access when it refuses CodeKavach.
- preset `agentrouter_codex`: The gateway answers only the clients on its own list and names itself for individual developers: read its terms, and ask it for access when it refuses CodeKavach.
- preset `agentrouter`: The gateway answers only the clients on its own list and names itself for individual developers: read its terms, and ask it for access when it refuses CodeKavach.
- preset `openrouter`: zero retention leaves out plugins and tools, which follow the terms of whoever runs them.
- preset `openrouter`: OpenRouter says that it stores no prompts unless you switch logging on; the company that serves the model follows its own policy, which differs per model.

## Presets

A provider entry with `preset = "<name>"` takes the preset's endpoint, model, key reference and options; anything set explicitly in the entry wins.

| preset | kind | endpoint | default model | key reference |
|--------|------|----------|---------------|---------------|
| `agentrouter` | `openai` | https://agentrouter.org/v1 | deepseek-v4.1-flash | env:CODEKAVACH_AGENTROUTER_API_KEY |
| `agentrouter_claude` | `cli-bridge` | https://agentrouter.org | deepseek-v4.1-flash | env:CODEKAVACH_AGENTROUTER_API_KEY |
| `agentrouter_codex` | `cli-bridge` | https://agentrouter.org/v1 | deepseek-v4.1-flash | env:CODEKAVACH_AGENTROUTER_API_KEY |
| `anthropic` | `anthropic` | https://api.anthropic.com | - | kind default |
| `gemini` | `gemini` | https://generativelanguage.googleapis.com/v1beta | - | kind default |
| `lmstudio` | `openai-compatible` | http://127.0.0.1:1234/v1 | - | kind default |
| `ollama` | `ollama` | http://127.0.0.1:11434 | - | kind default |
| `ollama-openai` | `openai-compatible` | http://127.0.0.1:11434/v1 | - | kind default |
| `openai` | `openai` | https://api.openai.com/v1 | - | kind default |
| `openrouter` | `openai-compatible` | https://openrouter.ai/api/v1 | - | env:OPENROUTER_API_KEY |
| `vllm` | `openai-compatible` | http://127.0.0.1:8000/v1 | - | kind default |
| `xai` | `xai` | https://api.x.ai/v1 | - | kind default |

## Built-in providers

These are present without configuration when named with `--provider <id>` (or as `llm.default_provider`) or when their key variable is set. `auto` never selects them.

- `agentrouter`: key in `CODEKAVACH_AGENTROUTER_API_KEY`, or in the file named by `CODEKAVACH_AGENTROUTER_API_KEY_FILE`
- `ollama`: key in `OLLAMA_HOST`, or in the file named by `OLLAMA_HOST_FILE`

## Conformance

`pytest tests/conformance -m conformance` checks every adapter kind offline and replays the responses recorded under `tests/conformance/cassettes/` by `tools/record_conformance.py` (bundled synthetic payload only). `CODEKAVACH_CONFORMANCE_LIVE=1` adds a live probe of the providers named in `CODEKAVACH_CONFORMANCE_PROVIDERS` (default `agentrouter`); it is skipped without a key.
