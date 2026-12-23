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

**Ollama from the environment.** When `OLLAMA_HOST` and `CODEKAVACH_OLLAMA_MODEL` are set, a provider named `ollama` exists without any configuration file. `OLLAMA_HOST` is read as Ollama reads it (`host`, `host:port` or a URL). A server that is not on this machine is a `private` provider: put its host on the allow-list. `CODEKAVACH_OLLAMA_TRUST_TIER=local` says that it does run on this machine, in another container. With `--provider ollama --model <name>` the model variable is not needed. `auto` never chooses this provider, and a `[llm.providers.ollama]` entry of your own replaces it.

Ollama in compose:

```console
$ docker compose --profile local-llm up -d
$ docker compose exec ollama ollama pull qwen2.5-coder:7b
```

Use model names that really run locally. Tags ending in `-cloud` run on the vendor's servers even though the client talks to a local daemon; the compose profile sets `OLLAMA_NO_CLOUD=1` to refuse them.

Local models mean the lowest disclosure (L0 sends nothing), at the price of weaker reasoning than a frontier model on subtle issues.

## Hosted providers

A hosted provider receives prepared payloads. Check its data-retention and training terms for your account before use; CodeKavach does not paraphrase vendor terms.

| Id | Kind | Key variable | Notes |
|----|------|--------------|-------|
| `agentrouter` | OpenAI Responses API gateway | `CODEKAVACH_AGENTROUTER_API_KEY` | Preset: base URL `https://agentrouter.org/v1`, model `gpt-5.6-sol`, Responses wire format. Used for the project demo. |
| `openai` | OpenAI | `OPENAI_API_KEY` | Chat or Responses API. |
| `anthropic` | Anthropic Messages API | `ANTHROPIC_API_KEY` | |
| `gemini`, `vertex` | Google | `GEMINI_API_KEY` / Vertex credentials | |
| `xai` | xAI | `XAI_API_KEY` | |
| `bedrock` | AWS Bedrock | AWS credentials | |
| `azure-openai` | Azure OpenAI | `AZURE_OPENAI_API_KEY` | For organisations that already contract with Azure. |
| `openrouter` | OpenAI-compatible | `OPENROUTER_API_KEY` | Chat completions. |
| `litellm`, `openai-compatible` | Any gateway | per provider | Point `base_url` at your gateway. |

### Using AgentRouter

AgentRouter is built in; naming it is enough.

```console
$ export CODEKAVACH_AGENTROUTER_API_KEY=...            # or put it in .env for compose
$ codekavach scan ./myproject --provider agentrouter --privacy-level L3 --accept-egress
```

In the dashboard choose `agentrouter` in the scan wizard. The adapter sends the headers the gateway requires and uses structured output so that the verdict is parsed rather than scraped. An unset key makes the provider show as not configured, and a scan with it fails before anything is sent.

### Configuring any provider

In `codekavach.toml` (written by `codekavach init`):

```toml
[llm]
default_provider = "primary"
allow_remote = true

[llm.providers.primary]
kind = "anthropic"
api_key = "env:ANTHROPIC_API_KEY"     # a reference; a plaintext key is refused
model = "claude-sonnet-4-5"          # choose the model you have access to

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

A `private` provider is still remote: it needs consent, and its minimum privacy level is that of the private tier. Use `local` only when the server is on the same machine as CodeKavach.

## Choosing a provider and a level

| Situation | Suggestion |
|-----------|------------|
| Demonstration, CI smoke test | `mock` or `replay`. |
| Client code that must not leave the network | `ollama` or another local server, level L0 or any. |
| Client code, hosted model allowed | A hosted provider at **L3** or **L4**, with the minimum level enforced by organisation policy. |
| Open-source code you own | Any provider at L1 or L2 is acceptable. |

The detection and leakage evaluations ([Evaluation](evaluation.md)) are how to compare a provider and a level on your own labelled code: `codekavach eval detection --provider NAME`.

## What the test button does

`providers test` and the dashboard **Test** button send a tiny fixed prompt through the same egress path as a scan, to confirm the key, the network path and the model name. It sends no project data. Raw error bodies from a provider are never printed, because some echo parts of the request.
