# LLM providers

<!-- Written by `uv run python tools/docs/gen_provider_page.py`; do not edit. -->

Every provider kind CodeKavach knows, the wire format its adapter speaks, and how far it has been verified. Adapters build requests and parse answers only; every request leaves through the egress guard, the ledger and the single transport (invariant I1).

The last column says what has really answered. "Request shape tested only" means that the requests and hand-written answers of that wire format are tested offline, and that no real endpoint of this kind has been recorded. [Provider conformance](../process/provider-conformance.md) says how a recording is made and how support may be described. The trust tier is that of a provider without a `trust_tier` of its own; an `openai-compatible` server at a loopback address is `local`.

| kind | name | wire format | trust tier | key | structured output | verification |
|------|------|-------------|------------|-----|-------------------|--------------|
| `anthropic` | Anthropic | anthropic-messages | public | yes | json_schema, tool, forced_tool, prompt | request shape tested only |
| `azure-openai` | Azure OpenAI | openai-chat | public | yes | json_schema, tool, forced_tool, json_object, prompt | request shape tested only |
| `bedrock` | AWS Bedrock | bedrock-converse | public | yes | json_schema, tool, forced_tool, prompt | request shape tested only |
| `cli-bridge` | Command line bridge | subprocess | public | no | prompt | request shape tested only |
| `custom` | Adapter plugin | plugin | public | no | - | request shape tested only |
| `gemini` | Google Gemini | gemini-generate-content | public | yes | json_schema, tool, forced_tool, json_object, prompt | request shape tested only |
| `litellm` | LiteLLM proxy | openai-chat | public | no | json_schema, tool, forced_tool, json_object, prompt | request shape tested only |
| `mock` | Mock (offline) | none | local | no | json_schema | answers in this process |
| `ollama` | Ollama (native) | ollama-chat | local | no | json_schema, json_object, prompt | request shape tested only |
| `openai` | OpenAI | openai-responses | public | yes | json_schema, tool, forced_tool, json_object, prompt | answer recorded from `agentrouter.org` on 2026-11-12 (`gpt-5.6-sol`, openai-responses), not from the vendor's own endpoint |
| `openai-compatible` | OpenAI-compatible server | openai-chat | public | no | json_schema, tool, forced_tool, json_object, prompt | request shape tested only |
| `replay` | Replay (recorded) | none | local | no | json_schema | answers in this process |
| `vertex` | Google Vertex AI | gemini-generate-content | public | yes | json_schema, tool, forced_tool, json_object, prompt | request shape tested only |
| `xai` | xAI | openai-chat | public | yes | json_schema, tool, forced_tool, json_object, prompt | request shape tested only |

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
| preset `deepseek` | DeepSeek | no | depends | depends | not-found | [2026-12-24](https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html) |
| preset `fireworks` | Fireworks AI | no | 0 | unknown | self-service | [2026-12-24](https://docs.fireworks.ai/guides/security_compliance/data_handling) |
| preset `groq` | Groq | no | 30 | unknown | self-service | [2026-12-24](https://console.groq.com/docs/your-data) |
| preset `model_studio` | Alibaba Cloud | no | depends | no | not-found | [2026-12-24](https://www.alibabacloud.com/help/en/model-studio/privacy-notice) |
| preset `moonshot` | Moonshot AI | no | depends | depends | agreement | [2026-12-24](https://platform.kimi.ai/docs/agreement/modeluse) |
| preset `openrouter` | OpenRouter | yes | depends | depends | self-service | [2026-12-24](https://openrouter.ai/docs/guides/privacy/provider-logging) |
| preset `together` | Together AI | no | depends | no | self-service | [2026-12-24](https://docs.together.ai/docs/administration/privacy) |
| preset `zai` | Z.ai (Jingsheng Hengxing Technology, Singapore) | no | depends | depends | agreement | [2026-12-24](https://docs.z.ai/legal-agreement/privacy-policy) |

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
- preset `deepseek`: The policy says that personal data is stored in the People's Republic of China, is used to train its models with a right to opt out, and is kept as long as necessary.
- preset `fireworks`: zero retention leaves out the Batch API, and the Responses API unless the request sets store to false.
- preset `fireworks`: Prompts and answers of open models are not logged or stored without your opt-in; the Responses API keeps them for up to 30 days by default.
- preset `groq`: zero retention leaves out batch jobs and fine-tuning, which are then unavailable.
- preset `groq`: Inference requests are not kept by default. They may be logged for up to 30 days to solve errors or to investigate abuse, unless you switch that off.
- preset `model_studio`: The page says that data of model calls is stored as the law requires, and does not say for how long. The region follows the address.
- preset `moonshot`: The terms allow the use of content to improve the services. Restrictions on training need a separate written agreement, and zero retention is for enterprise customers.
- preset `openrouter`: zero retention leaves out plugins and tools, which follow the terms of whoever runs them.
- preset `openrouter`: OpenRouter says that it stores no prompts unless you switch logging on; the company that serves the model follows its own policy, which differs per model.
- preset `together`: zero retention leaves out passthrough models, which another company serves and which need prompt storage.
- preset `together`: New organisations start with zero retention. With prompt storage on, requests are kept until you delete them. Passthrough models are served by another company.
- preset `zai`: Requests and answers of the API are kept as far as needed to provide it, prevent abuse and obey the law, without a number of days. They train models only as needed for safety, abuse prevention and feedback.

## Presets

A provider entry with `preset = "<name>"` takes the preset's endpoint, model, key reference and options; anything set explicitly in the entry wins.

| preset | kind | endpoint | trust tier | default model | key reference |
|--------|------|----------|------------|---------------|---------------|
| `agentrouter` | `openai` | https://agentrouter.org/v1 | public | deepseek-v4.1-flash | env:CODEKAVACH_AGENTROUTER_API_KEY |
| `agentrouter_claude` | `cli-bridge` | https://agentrouter.org | public | deepseek-v4.1-flash | env:CODEKAVACH_AGENTROUTER_API_KEY |
| `agentrouter_codex` | `cli-bridge` | https://agentrouter.org/v1 | public | deepseek-v4.1-flash | env:CODEKAVACH_AGENTROUTER_API_KEY |
| `anthropic` | `anthropic` | https://api.anthropic.com | public | - | kind default |
| `deepseek` | `openai-compatible` | https://api.deepseek.com | public | - | env:DEEPSEEK_API_KEY |
| `fireworks` | `openai-compatible` | https://api.fireworks.ai/inference/v1 | public | - | env:FIREWORKS_API_KEY |
| `gemini` | `gemini` | https://generativelanguage.googleapis.com/v1beta | public | - | kind default |
| `groq` | `openai-compatible` | https://api.groq.com/openai/v1 | public | - | env:GROQ_API_KEY |
| `llama_cpp` | `openai-compatible` | http://127.0.0.1:8080/v1 | local | - | kind default |
| `lmstudio` | `openai-compatible` | http://127.0.0.1:1234/v1 | local | - | kind default |
| `localai` | `openai-compatible` | http://127.0.0.1:8080/v1 | local | - | kind default |
| `model_studio` | `openai-compatible` | https://dashscope-intl.aliyuncs.com/compatible-mode/v1 | public | - | env:DASHSCOPE_API_KEY |
| `moonshot` | `openai-compatible` | https://api.moonshot.ai/v1 | public | - | env:MOONSHOT_API_KEY |
| `ollama` | `ollama` | http://127.0.0.1:11434 | local | - | kind default |
| `ollama-openai` | `openai-compatible` | http://127.0.0.1:11434/v1 | local | - | kind default |
| `ollama_openai` | `openai-compatible` | http://127.0.0.1:11434/v1 | local | - | kind default |
| `openai` | `openai` | https://api.openai.com/v1 | public | - | kind default |
| `openrouter` | `openai-compatible` | https://openrouter.ai/api/v1 | public | - | env:OPENROUTER_API_KEY |
| `sglang` | `openai-compatible` | http://127.0.0.1:30000/v1 | local | - | kind default |
| `together` | `openai-compatible` | https://api.together.ai/v1 | public | - | env:TOGETHER_API_KEY |
| `vllm` | `openai-compatible` | http://127.0.0.1:8000/v1 | local | - | kind default |
| `xai` | `xai` | https://api.x.ai/v1 | public | - | kind default |
| `zai` | `openai-compatible` | https://api.z.ai/api/paas/v4 | public | - | env:ZAI_API_KEY |

## Built-in providers

Any preset can be named with `--provider <id>` or as `llm.default_provider`, with `--model` when it has no default model. The built-in ones are also present, without being named, when these variables are set. `auto` never selects a preset that is not configured.

- `agentrouter`: its key in `CODEKAVACH_AGENTROUTER_API_KEY`, or in the file named by `CODEKAVACH_AGENTROUTER_API_KEY_FILE`
- `ollama`: its address in `OLLAMA_HOST` and a model in `CODEKAVACH_OLLAMA_MODEL`

## Conformance

`pytest tests/conformance -m conformance` checks every adapter kind offline and replays the responses recorded under `tests/conformance/cassettes/` by `tools/record_conformance.py` (bundled synthetic payload only). `CODEKAVACH_CONFORMANCE_LIVE=1` adds a live probe of the providers named in `CODEKAVACH_CONFORMANCE_PROVIDERS` (default `agentrouter`); it is skipped without a key, and refused for a provider whose retention terms nobody has read.
