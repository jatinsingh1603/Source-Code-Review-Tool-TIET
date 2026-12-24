# Provider guide

A provider is the model that reviews the candidate findings. CodeKavach talks to every provider through the same layer: a payload is prepared by the privacy layer, checked by the egress guard, recorded in the ledger and only then sent. A provider never sees a file path, a secret or an original identifier, and which level of preparation applies depends on the provider's trust tier.

List what is available and test one:

```console
$ codekavach providers list
$ codekavach providers test agentrouter
```

In the dashboard: **Providers**, **Run health checks** (each configured provider is tested; one without its key is skipped and shows **Key missing**).

## Local providers (nothing leaves the machine)

| Provider | Use |
|----------|-----|
| `mock` | Canned answers; for demonstrations and checking the pipeline. It has no judgement, so its verdicts say nothing about your code. |
| `replay` | Answers from recorded cassettes (for example `fixtures/kavachbank/cassettes`). Reproducible offline demos and tests. |
| `ollama` | A model served by [Ollama](https://ollama.com) on this machine or in the compose `local-llm` profile. Local only on a loopback address; on any other host it is remote and needs consent and the host allow-list. |
| `vllm`, `lmstudio`, `ollama-openai` | Local OpenAI-compatible servers (presets). |

**Ollama from the environment.** When `OLLAMA_HOST` and `CODEKAVACH_OLLAMA_MODEL` are set, a provider named `ollama` exists without any configuration file. `OLLAMA_HOST` is read as Ollama reads it (`host`, `host:port` or a URL). A server that is not on this machine is a `private` provider: put its host on the allow-list. `CODEKAVACH_OLLAMA_TRUST_TIER=local` says that it does run on this machine, in another container. With `--provider ollama --model <name>` the model variable is not needed. `auto` never chooses this provider. A `[llm.providers.ollama]` entry of your own replaces it.

Ollama in compose:

```console
$ echo 'CODEKAVACH_OLLAMA_MODEL=qwen2.5-coder:7b' >> .env
$ docker compose --profile local-llm up -d
$ docker compose exec ollama ollama pull qwen2.5-coder:7b
```

Use model names that really run locally. Tags ending in `-cloud` run on the vendor's servers even though the client talks to a local daemon; the compose profile sets `OLLAMA_NO_CLOUD=1` to refuse them.

Local models mean the lowest disclosure (L0 sends nothing), at the price of weaker reasoning than a frontier model on subtle issues.

## Hosted providers

A hosted provider receives prepared payloads. What it keeps, whether it trains on them and whether it passes them on is a matter of its terms and your contract: see [what a provider does with payloads](#what-a-provider-does-with-payloads), and check your own contract before use.

| Id | Kind | Key variable | Notes |
|----|------|--------------|-------|
| `agentrouter` | OpenAI Responses API gateway | `CODEKAVACH_AGENTROUTER_API_KEY` | An intermediary; read [Using AgentRouter](#using-agentrouter) first. Preset: base URL `https://agentrouter.org/v1`, model `gpt-5.6-sol`, Responses wire format. |
| `openai` | OpenAI | `OPENAI_API_KEY` | Responses API; `options.wire_api = "chat"` uses Chat Completions. |
| `anthropic` | Anthropic Messages API | `ANTHROPIC_API_KEY` | Some models need 30-day retention; see [models and retention](#anthropic-models-and-retention). |
| `gemini`, `vertex` | Google | `GEMINI_API_KEY` / Vertex credentials | |
| `xai` | xAI | `XAI_API_KEY` | |
| `bedrock` | AWS Bedrock (Converse) | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, or `aws_profile` | Needs `region`. |
| `azure-openai` | Azure OpenAI | `AZURE_OPENAI_API_KEY` | For organisations that already contract with Azure. Chat Completions of a deployment; `options.wire_api = "responses"` uses the Responses API of the resource. |
| `openrouter` | OpenAI-compatible | `OPENROUTER_API_KEY` | An intermediary. Chat completions. |
| `litellm`, `openai-compatible` | Any gateway | per provider | Point `base_url` at your gateway. A LiteLLM proxy is an intermediary: also on this machine it counts as local only with an explicit `trust_tier`. |

### Using AgentRouter

AgentRouter is built in; naming it is enough.

```console
$ export CODEKAVACH_AGENTROUTER_API_KEY=...            # or put it in .env for compose
$ codekavach scan ./myproject --provider agentrouter --privacy-level L3 --accept-egress
```

Three things to settle before you use it for client code:

- **It is an additional data processor.** AgentRouter is a gateway, not the vendor of the model. It receives every payload, and so does the vendor behind it. Your client's agreement must cover both.
- **Its terms are not verified.** Nobody in this project has read AgentRouter's retention and training terms, so CodeKavach states none. The recorded conformance answer of the gateway said `store: true` although the request asked for `store: false`; when an answer says so, the scan [warns about it](#notices-about-the-model-review).
- **The preset identifies itself as another client.** It sends the client identification headers of the Codex CLI (`user-agent: codex_cli_rs/0.50.0` and `originator: codex_cli_rs`), because the gateway refuses other clients. Confirm with the operator of the gateway that this is permitted for your account. No other provider or preset sends such headers, and the preset does not send them to another host when you change its `base_url`.

The model of the preset is not offered to every key. When the gateway says that it is not, the error names the setting: `llm.providers.agentrouter.model`, or `--model` for one run.

In the dashboard choose `agentrouter` in the scan wizard. The answer is requested as structured output, so that the verdict is parsed rather than scraped. An unset key makes the provider show as not configured, and a scan with it fails before anything is sent.

### What a provider does with payloads

`codekavach providers list`, the question that asks for consent, the **Providers** page, the privacy attestation and the report all say who receives the payloads, how long they are kept, whether they are used for training, and what a zero-retention programme leaves out. The facts, with the page each was read from and the day, are in the [provider reference](../reference/providers.md#retention-training-and-processors). They describe the provider's standard terms, not your contract. "Terms not verified" means that nobody has read a page; nothing is guessed.

The host decides which entry applies: an `openai` provider whose `base_url` is a gateway is not described with OpenAI's terms. An **intermediary** (AgentRouter, OpenRouter, a LiteLLM proxy) passes payloads on to the vendor of the model and is an additional data processor. It is in the `public` tier, also at a loopback address, unless you write a `trust_tier` ([ADR-0017](../adr/0017-provider-terms-are-data.md)).

If your contract says something else, keep your own record and name it in your user configuration:

```toml
[llm]
provider_terms_file = "/etc/codekavach/provider-terms.yaml"   # an absolute path
```

```yaml
schema_version: 1
providers:              # by provider id; kinds: and presets: work too
  primary:
    operator: Anthropic
    hosting: vendor     # vendor, aggregator, self or depends
    retention_days: 0
    training: "no"
    zero_retention: agreement
    note: Zero-retention addendum of 1 March 2026.
    checked: 2026-12-01
```

An entry under `kinds:` or `presets:` that names no `hosts` replaces the shipped one for the vendor's own hosts. The file changes the wording only. To let `llm.require_zero_retention` accept a provider, set `zero_retention = true` on it.

### Configuring any provider

In `codekavach.toml` (written by `codekavach init`):

```toml
[llm]
default_provider = "primary"
allow_remote = true

[llm.providers.primary]
kind = "anthropic"
api_key = "env:ANTHROPIC_API_KEY"     # a reference; a plaintext key is refused
model = "claude-sonnet-5-6"          # choose the model you have access to

[llm.providers.internal]
kind = "openai-compatible"
base_url = "https://llm.internal.example/v1"
api_key = "file:/run/secrets/internal_llm_key"
model = "qwen2.5-coder-32b"

[privacy.egress]                      # every host a request may go to, by exact name
provider_host_allowlist = ["api.anthropic.com", "llm.internal.example"]
```

**The host must be on the allow-list.** A provider without a `base_url` uses its vendor's own endpoint, and that host is checked like any other:

| Kind | Host |
|------|------|
| `anthropic` | `api.anthropic.com` |
| `openai` | `api.openai.com` |
| `gemini` | `generativelanguage.googleapis.com` |
| `xai` | `api.x.ai` |
| `bedrock` | `bedrock-runtime.<region>.amazonaws.com` |
| `vertex` | `<location>-aiplatform.googleapis.com` (`aiplatform.googleapis.com` for location `global`) |

If the default provider's host is missing, the configuration is refused with CK-CFG-034 and the message names the host to add. `providers test` reports `host_not_allowed` for any other provider. Only the unchanged endpoint of a preset (`preset = "anthropic"`, `agentrouter` and so on) is accepted without being listed, because it ships with the release; change its `base_url` and it must be listed too. The reasoning is in [ADR-0012](../adr/0012-provider-endpoints-and-plain-http.md).

Key references are `env:NAME`, `file:/path` or `keyring:name`. The configuration loader refuses a plaintext key. Every option is in the [configuration reference](../configuration/reference.md).

`aws_profile` signs Bedrock requests with the access keys of that profile in `~/.aws/credentials` or `~/.aws/config` (or the files `AWS_SHARED_CREDENTIALS_FILE` and `AWS_CONFIG_FILE` name). A named profile is used alone: when it holds no access keys, the provider counts as not configured rather than signing with the `AWS_*` variables. Single sign-on and assumed roles are not read; export their temporary keys with `aws configure export-credentials` instead.

#### Anthropic models and retention

Claude Opus 5.6 is offered only with 30-day data retention. Under a zero-retention agreement use a model that supports one, such as `claude-opus-5-5`, and check it against your contract before you set `zero_retention = true`.

### A model server on your own network

A vLLM, LM Studio or Ollama server on another machine is reached over HTTPS like any other host. If it has no TLS, plain HTTP is accepted when all of this is written down:

```toml
[llm.providers.lab]
kind = "openai-compatible"
model = "qwen2.5-coder-32b"
base_url = "http://10.0.0.5:8000/v1"
allow_insecure_http = true            # the payload crosses your network unencrypted
trust_tier = "private"                # or "local"; it must be written out

[privacy.egress]
provider_host_allowlist = ["10.0.0.5"]
```

Every address the host name resolves to must be loopback or private (10/8, 172.16/12, 192.168/16, fc00::/7). The request goes to the address that was checked, directly and not through a proxy, so a name that is re-pointed afterwards changes nothing. Plain HTTP to a public address is refused whatever the settings say (`public_address_not_allowed`).

A `private` provider is still remote: it needs consent, and its minimum privacy level is that of the private tier. Use `local` only when the server is on the same machine as CodeKavach. Over HTTPS too, a `local` provider that is not at a loopback address must be on the allow-list, and its name must resolve to loopback or private addresses only.

### Request settings

These keys may stand in `[llm]` for every provider, or in the `options` table of one provider, which wins:

| Key | Default | What it does |
|-----|---------|--------------|
| `temperature` | not sent | Current reasoning models refuse a request that carries a temperature, so none is sent unless you set one. Ollama gets 0. |
| `max_output_tokens` | 8192 | Room for the answer, hidden reasoning included. An answer cut off at the limit is asked once more with twice the room. |
| `reasoning_effort` | not sent | `none`, `minimal`, `low`, `medium`, `high`, `xhigh` or `max`. A level the provider does not have is refused before anything is sent. |

These exist in `options` only:

| Key | What it does |
|-----|--------------|
| `structured_mode` | Pins how the answer's shape is asked for: `json_schema` (the default where it exists), `tool` (a strict tool the model may call), `forced_tool` (for Claude models older than structured outputs), `json_object` or `prompt`. The [provider reference](../reference/providers.md) lists the modes of each kind. |
| `context_window` | The model's context window in tokens, for a model whose window differs from the adapter's assumption. A prompt that does not fit is not sent. For Ollama it is also the upper limit of `num_ctx`; the default is 32768. |
| `wire_api` | `responses` or `chat`, for `openai`, `openai-compatible`, `litellm`, `xai` and `azure-openai`. |
| `data_collection` | For OpenRouter only: `deny` (the default) asks it to use only companies that neither keep nor train on requests, `allow` lifts that. With `zero_retention = true` on the provider the request also asks for zero-retention endpoints only (`zdr`). |

When a provider answers 400 or 422, the request is sent again in another form: without the setting the answer names, with the output limit or the context window it states, or with the next weaker structured mode. If the new form is refused for another reason, one more change is made; if the answer is the same, none is. Each request passes the egress guard and the ledger, so the ledger shows all of them. What worked is used for the rest of the scan. After two candidates for which no change helped, no more changes are tried. A mode you pinned is not changed.

A 400 that is about the code and not about the request is never answered with a changed request: a content filter that stopped the prompt, a prompt that is too long, and Bedrock's report that an answer could not be held to the schema (the same request is then asked again).

A busy provider (408, 429, 500, 502, 503, 504 and 529) is asked again up to `llm.max_retries` times, after the time its `Retry-After` names. A 429 that says that the account's quota or spend limit is used up is not repeated.

### Prices and limits

`[llm.budget]` limits one scan by requests, tokens or cost. Before a request goes, its estimated input and its whole output limit are reserved, so a request that could pass a limit is not sent. The candidates that are left keep their deterministic result; the scan says how many, the report lists them as not reviewed, and the exit code does not change.

CodeKavach ships no price list, because prices change and differ per contract ([ADR-0013](../adr/0013-prices-are-not-shipped.md)). A cost limit therefore needs what you pay, in US dollars per million tokens:

```toml
[llm.providers.claude]
preset = "anthropic"
api_key = "env:ANTHROPIC_API_KEY"
model = "claude-sonnet-5-6"
price_input_per_mtok = 2.0     # an example; enter the prices of your contract
price_output_per_mtok = 10.0

[llm.budget]
max_cost_usd = 5.0
```

Without prices the cost shows as unknown, and a cost limit gives the warning [CK-CFG-080](../configuration/error-codes.md#ck-cfg-080).

The estimate printed before the first request is an upper figure for the requests that are planned. A second look (`llm.verify`) is counted for the share `llm.verify_share` of the findings, although only some answers call for one. It does not count retries, further context rounds or hidden reasoning, and answers from the cache cost nothing.

### When a candidate was not reviewed

| Code | Meaning | What to do |
|------|---------|------------|
| `llm_budget_exhausted` | A limit of `llm.budget` was reached; the candidate was not sent. | Raise the limit, or review fewer candidates with `llm.review_limit`. |
| `llm_output_truncated` | The answer was cut off, also with twice the room. | Raise `max_output_tokens`, or lower `reasoning_effort`. |
| `llm_prompt_too_large` | The prompt does not fit the context window. It was not sent, or the provider refused it for its length. | Set `context_window` to the model's real window, or use a model with a larger one. |
| `llm_refused` | The model, or a content filter in front of it, declined. | Use another model for this code. Claude models apply safeguards of their own to security topics: finding vulnerabilities in source code is allowed, but an ordinary review can be declined. Anthropic's [Cyber Verification Program](https://support.claude.com/en/articles/14604842) is for organisations whose work this blocks. If you pinned `llm.prompt_version`, remove the pin: older prompts ask for the model's reasoning, which current Claude models may decline. |
| `llm_output_invalid` | The answer did not match the schema, also when asked again. | Use a model with structured output, or another `structured_mode`. |
| `llm_request_failed` | The provider could not be reached or answered with an error. | Run `codekavach providers test`. |

### Notices about the model review

Four things change what the verdicts of a scan are worth, so they are said by the scan command, in its JSON (`data.notices`), on the scan's page and among the limitations of the report:

| Code | Meaning | What to do |
|------|---------|------------|
| `provider_fallback_mock` | `default_provider = "auto"` found no provider it may use, so the mock provider answered. Its verdicts are illustrative. The message names each provider that was passed over and the reason: remote not allowed, zero retention required, or no key; or that none is configured. `data.provider.fallback_reason` holds it for scripts. | Configure a provider, or name one with `--provider`. |
| `provider_endpoint_refused` | `auto` chose a provider whose host the egress settings do not permit, so every request was blocked. (A provider you name yourself is refused before the scan, with CK-CFG-034.) | Do what the message says: usually add the host to `privacy.egress.provider_host_allowlist`. |
| `model_not_available` | The provider answered that it does not know the model, or does not offer it to your key. Such an answer is not retried. If the model has not answered before, no further candidate is sent. | Set `llm.providers.<id>.model` (or `--model` for one run) to a model your key may use. |
| `response_stored_by_provider` | A Responses API answer said `store: true` although the request asked for `store: false`. | Check the provider's retention terms before you send more. |

## Choosing a provider and a level

| Situation | Suggestion |
|-----------|------------|
| Demonstration, CI smoke test | `mock` or `replay`. |
| Client code that must not leave the network | `ollama` or another local server at any level from L1 to L4; or L0, at which no model is asked. |
| Client code, hosted model allowed | A hosted provider at **L3** or **L4**, with the minimum level enforced by organisation policy. |
| Open-source code you own | Any provider at L1 or L2 is acceptable. |

The detection and leakage evaluations ([Evaluation](evaluation.md)) are how to compare a provider and a level on your own labelled code: `codekavach eval detection --provider NAME`.

## What the test button does

`providers test` and the dashboard **Test** button send a tiny fixed prompt through the same egress path as a scan, to confirm the key, the network path and the model name. It sends no project data. Raw error bodies from a provider are never printed, because some echo parts of the request.
