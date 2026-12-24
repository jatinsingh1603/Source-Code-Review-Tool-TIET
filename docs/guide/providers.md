# Provider guide

A provider is the model that reviews the candidate findings. CodeKavach talks to every provider through the same layer: a payload is prepared by the privacy layer, checked by the egress guard, recorded in the ledger and only then sent. At L2 and stricter levels the payload holds pseudonyms instead of your names; at L1 it holds your code with only secrets, personal data and listed terms replaced. The location of a file is not part of a payload. The trust tier of a provider sets the least strict level it may receive.

List what is available and test one:

```console
$ codekavach providers list
$ codekavach providers test agentrouter
```

### Ids, presets and kinds

- An **id** is the name you give to `--provider`, `llm.default_provider` and `providers test`. It is the name of a `[llm.providers.<id>]` table in your configuration, or the name of a preset.
- A **preset** ships with CodeKavach: an address, a reference to a key and the request options of one service. You can name it without configuring anything. If it has no default model, add `--model`; CodeKavach does not choose one for you. `auto` never picks a preset that you have not configured, and the configuration file of a project that you have not trusted cannot name one. On a server a scan can use a preset only after an operator configured it or made it the default provider, or after the organisation saved a key for it.
- A **kind** is the interface that a provider speaks. It is not an id: a provider of a kind such as `azure-openai` needs settings of yours, so it is [configured](#configuring-any-provider) under an id you choose.

```console
$ export GROQ_API_KEY=...
$ codekavach providers test groq --model openai/gpt-oss-120b
$ codekavach scan . --provider groq --model openai/gpt-oss-120b --privacy-level L3
```

The same preset in the configuration, where you can change any part of it:

```toml
[llm.providers.groq]
preset = "groq"
model = "openai/gpt-oss-120b"
```

In the dashboard: **Providers**, **Run health checks** (each configured provider is tested; one without its key is skipped and shows **Key missing**).

### Adding a provider on the dashboard

A server operator can add one under **Providers**, **+ Add provider**. Choose a hosted service, which keeps its own address, or a request protocol and the address of your gateway or model server. The host must be on `privacy.egress.provider_host_allowlist` in the server's configuration; the form lists the hosts that are.

- **Key.** Each organisation saves its own under **Admin**, or the operator sets `CODEKAVACH_PROVIDER_<ID>_API_KEY` on the server. When the address of a provider changes, saved keys are deleted, so that no key goes to a host it was not saved for.
- **Terms.** Say who runs the service and what you read about retention and training, with the date. The consent question, the attestation and the reports then say it too. In a configuration file the same facts go under `[llm.providers.<id>.terms]`.
- **Prices.** With both prices set, the page shows what the tokens of a month cost.

**Run** under **Conformance** asks the provider two fixed questions about made-up code and says how it answered: whether the answer had the right shape, whether it named only what was sent, and whether half an answer is refused. **Ledger entry** shows what was sent. The table **Provider selection** says which provider a scan would use now, and why others are passed over.

## Local providers (nothing leaves the machine)

| Id | Address | Use |
|----|---------|-----|
| `mock` | none | Answers made up on this machine from the engine's finding, to check the pipeline. It has no judgement, so its verdicts say nothing about your code. |
| `ollama` | `http://127.0.0.1:11434` | A model served by [Ollama](https://ollama.com) on this machine or in the compose `local-llm` profile. Local only on a loopback address; on any other host it is remote and needs consent and the host allow-list. |
| `ollama_openai` | `http://127.0.0.1:11434/v1` | The same server through its OpenAI-compatible interface. |
| `vllm` | `http://127.0.0.1:8000/v1` | [vLLM](https://docs.vllm.ai). |
| `sglang` | `http://127.0.0.1:30000/v1` | [SGLang](https://github.com/sgl-project/sglang). |
| `llama_cpp` | `http://127.0.0.1:8080/v1` | `llama-server` of [llama.cpp](https://github.com/ggml-org/llama.cpp). |
| `localai` | `http://127.0.0.1:8080/v1` | [LocalAI](https://localai.io). |
| `lmstudio` | `http://127.0.0.1:1234/v1` | LM Studio. |

The CodeKavach server also uses port 8080. When it runs on the same machine as llama.cpp or LocalAI, start one of them on another port and set `base_url`.

The kind `replay` answers from recorded files in the directory that `cassette_dir` names (for example `fixtures/kavachbank/cassettes`), for reproducible offline runs and tests.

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

| Id | Service | Key variable | Notes |
|----|---------|--------------|-------|
| `agentrouter` | AgentRouter, OpenAI Responses API | `CODEKAVACH_AGENTROUTER_API_KEY` | An intermediary; read [Using AgentRouter](#using-agentrouter) first. Its default model is `deepseek-v4.1-flash`. |
| `agentrouter_claude`, `agentrouter_codex` | AgentRouter through a command | `CODEKAVACH_AGENTROUTER_API_KEY` | Runs the Claude Code or Codex CLI that you installed; off until `llm.allow_command_providers` is set. |
| `openai` | OpenAI | `OPENAI_API_KEY` | Responses API; `options.wire_api = "chat"` uses Chat Completions. |
| `anthropic` | Anthropic Messages API | `ANTHROPIC_API_KEY` | Some models need 30-day retention; see [models and retention](#anthropic-models-and-retention). |
| `gemini` | Google Gemini API | `GEMINI_API_KEY` | |
| `xai` | xAI | `XAI_API_KEY` | |
| `openrouter` | OpenRouter | `OPENROUTER_API_KEY` | An intermediary. Chat completions. |
| `groq` | Groq | `GROQ_API_KEY` | Serves open-weight models. |
| `together` | Together AI | `TOGETHER_API_KEY` | Serves open-weight models. Its passthrough models are run by another company. |
| `fireworks` | Fireworks AI | `FIREWORKS_API_KEY` | Serves open-weight models. |
| `deepseek` | DeepSeek | `DEEPSEEK_API_KEY` | Data is stored in the People's Republic of China. JSON mode, because the service documents no schema. |
| `model_studio` | Alibaba Cloud Model Studio | `DASHSCOPE_API_KEY` | The Singapore region. For another region, or the address of your own workspace, set `base_url`. |
| `zai` | Z.ai (GLM models) | `ZAI_API_KEY` | JSON mode, because the service documents no schema. |
| `moonshot` | Moonshot AI (Kimi models) | `MOONSHOT_API_KEY` | |

These kinds need settings of your own, under an id you choose:

| Kind | Key variable | What to set |
|------|--------------|-------------|
| `azure-openai` | `AZURE_OPENAI_API_KEY`, or [a sign-in](#signing-in-to-a-cloud) | `base_url` of your resource, and `model` or `azure_deployment`. For organisations that already contract with Azure. Chat Completions of a deployment; `options.wire_api = "responses"` uses the Responses API of the resource. |
| `bedrock` | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, `aws_profile`, or [a sign-in](#signing-in-to-a-cloud) | `region`. Uses the Converse API. |
| `vertex` | `VERTEX_ACCESS_TOKEN`, or [a sign-in](#signing-in-to-a-cloud) | `options.project` and `options.location`. |
| `litellm` | named by `api_key` | `base_url` of your proxy. It is an intermediary: also on this machine it counts as local only with an explicit `trust_tier`. |
| `openai-compatible` | named by `api_key` | `base_url` of any other server or gateway. |
| `cli-bridge` | none | `command`; see [a provider that is a command](#a-provider-that-is-a-command). |
| `custom` | named by `api_key` | `base_url` and `adapter`, the name of an adapter from a plugin; see [an adapter from a plugin](#an-adapter-from-a-plugin). |

```toml
[llm.providers.azure]
kind = "azure-openai"
base_url = "https://my-resource.openai.azure.com"
azure_deployment = "reviewer"
model = "your-model"             # the model behind the deployment

[llm.providers.aws]
kind = "bedrock"
region = "eu-west-1"
model = "your-model-id"          # as the Bedrock console lists it
```

### An adapter from a plugin

A plugin can bring the adapter for a service that CodeKavach does not know. Install the plugin, allow its distribution by name and name its adapter:

```toml
[plugins]
allow_distributions = ["acme-codekavach"]

[llm.providers.acme]
kind = "custom"
adapter = "acme"
base_url = "https://llm.acme.example"
model = "acme-large"
api_key = "env:ACME_API_KEY"
```

The adapter runs inside CodeKavach and is given the API key, so allow only a distribution you trust. A repository that is scanned cannot set either key. Each request passes the egress guard and the ledger like any other, and the provider counts as a public one until you set `trust_tier`. A plugin cannot replace an adapter that CodeKavach ships.

When the adapter cannot be used, the scan sends nothing and names the reason:

| Reason | What to do |
|--------|------------|
| `adapter_disabled` | `plugins.disable` holds `provider:<name>`. This also works for the kinds CodeKavach ships. |
| `adapter_unavailable` | No installed distribution registers this name. Compare it with `codekavach plugins list`. |
| `adapter_distribution_not_allowed` | Add the distribution to `plugins.allow_distributions`. |
| `adapter_registered_twice` | Two allowed distributions register the name. Allow only one of them. |
| `adapter_not_loaded`, `adapter_invalid` | The plugin fails to load, or does not register an adapter. Ask its author. |

### Using AgentRouter

AgentRouter is built in; naming it is enough.

```console
$ export CODEKAVACH_AGENTROUTER_API_KEY=...            # or put it in .env for compose
$ codekavach scan ./myproject --provider agentrouter --privacy-level L3 --accept-egress
```

Three things to settle before you use it for client code:

- **It is an additional data processor.** AgentRouter is a gateway, not the vendor of the model. It receives every payload, and so does the vendor behind it. Your client's agreement must cover both.
- **Its terms are not verified.** Nobody in this project has read AgentRouter's retention and training terms, so CodeKavach states none. The recorded conformance answer of the gateway said `store: true` although the request asked for `store: false`; when an answer says so, the scan [warns about it](#notices-about-the-model-review).
- **It decides which clients it answers.** CodeKavach identifies itself as `codekavach/<version>` to every provider and never as another program. AgentRouter answers only the clients on its own list; when it refuses, the reason is `client_not_accepted`. Then either ask AgentRouter's support to accept CodeKavach for your account, or use one of its documented clients, below.

The model of the preset is `deepseek-v4.1-flash`. The gateway decides which models a key may use, and its list changes. When it answers that a model is not offered, the error names the setting to change: `llm.providers.agentrouter.model`, or `--model` for one run.

**Through Claude Code or the Codex CLI.** AgentRouter documents both ([Claude Code](https://agentrouter.org/docs/claude-code.html), [Codex](https://agentrouter.org/docs/codex.html)). Install one, read [what running a command means](#a-provider-that-is-a-command) and AgentRouter's [terms](https://agentrouter.org/docs/terms.html), which name the service as one for individual developers, and then:

```console
$ export CODEKAVACH_AGENTROUTER_API_KEY=...
$ export CODEKAVACH_LLM__ALLOW_COMMAND_PROVIDERS=true
$ codekavach providers test agentrouter_claude         # or agentrouter_codex
$ codekavach scan ./myproject --provider agentrouter_claude --privacy-level L3 --accept-egress
```

The published container image contains neither client.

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

`aws_profile` signs Bedrock requests with the access keys of that profile in `~/.aws/credentials` or `~/.aws/config` (or the files `AWS_SHARED_CREDENTIALS_FILE` and `AWS_CONFIG_FILE` name). A named profile is used alone: when it holds no access keys, the provider counts as not configured rather than signing with the `AWS_*` variables. Roles and single sign-on are chosen with an `identity` table, as follows.

#### Signing in to a cloud

A provider of kind `vertex`, `azure-openai` or `bedrock` can sign in to its cloud instead of using a fixed key. CodeKavach then asks for a short-lived credential before the first request and again five minutes before it runs out, so a scan can outlast it.

| `identity.method` | Kind | Signs in as | Also needs |
|-------------------|------|-------------|------------|
| `service_account` | `vertex` | A service account | `api_key`: its JSON key file |
| `metadata_server` | `vertex` | The service account of the Google Cloud machine | nothing |
| `client_secret` | `azure-openai` | An Entra application | `tenant_id`, `client_id`, `api_key`: its secret |
| `workload_identity` | `azure-openai` | An Entra application, with a token of your platform | `tenant_id`, `client_id`, `api_key`: the token's file, which is read again each time |
| `assume_role` | `bedrock` | An AWS role | `role_arn`, and the keys of `aws_profile` or the `AWS_*` variables to assume it with |
| `sso` | `bedrock` | The role of an IAM Identity Center profile | `aws_profile`, after `aws sso login --profile NAME` |
| `instance_role` | `bedrock` | The role of the EC2 machine | nothing |

```toml
[llm.providers.vertex]
kind = "vertex"
model = "MODEL-ID"                       # one that your project offers
api_key = "file:/run/secrets/vertex-service-account.json"
options = { project = "my-project", location = "europe-west4" }

[llm.providers.vertex.identity]
method = "service_account"
```

- What `api_key` names is used for the sign-in only. The model provider gets the short-lived credential.
- The credential stays in memory for the length of the scan.
- No code goes to the sign-in service. Each sign-in is written beside the egress ledger before it is made; `codekavach privacy ledger show` lists provider, method and host.
- The hosts are fixed and need no entry in `provider_host_allowlist`. The model endpoint still does.
- When a sign-in fails, nothing is sent and the scan names the reason (`sign_in_failed`).
- The `airgapped` profile refuses an `identity` table ([CK-CFG-036](../configuration/error-codes.md#ck-cfg-036)), and the configuration file of a scanned repository cannot add one.
- The public clouds are covered. The sovereign clouds of Azure and the China regions of AWS have other hosts and are not.

The tests run these methods against recorded forms of the services' answers. Run `codekavach providers test` with your own account before the first scan.

A Bedrock model id with an area before it, such as `eu.anthropic.claude-sonnet-5-6`, is an inference profile: Bedrock chooses a region of that area for each request. The configuration check says so ([CK-CFG-081](../configuration/error-codes.md#ck-cfg-081)), because a contract may name one region.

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

### A model on your network for the strictest code

At level L0 no hosted provider is asked, so by default those findings are rated from the analysis alone. Name a model of your own and it reviews them, in the same scan in which a hosted provider reviews the rest:

```toml
[llm]
default_provider = "anthropic"
local_provider = "lab"          # an entry below, with trust_tier = "local"
routing = "by_level"            # or "local_first"

[llm.providers.lab]
kind = "openai-compatible"
model = "qwen2.5-coder-32b"
base_url = "https://gpu.example.org/v1"
trust_tier = "local"

[privacy.egress]
provider_host_allowlist = ["gpu.example.org"]
```

These are settings of your own configuration, not of the project's. On a server, choose the model under **Settings**, **Organisation defaults**, **Model on your own network**.

- `by_level`: the local model gets the findings at L0. Everything else goes to the default provider as before.
- `local_first`: it gets the findings at L1, L2 and L3 as well, first. The default provider is asked only where the answer left the finding open or could not be used. Findings at L4 go to the default provider directly.
- An L0 finding is never passed on, and a `never_send` path is shown to no model at all.
- When the local model does not answer, nothing is sent elsewhere instead. The finding keeps its rating from the analysis, with the reason `llm_local_unavailable`.
- Your model gets a sanitised payload too. It is prepared at the level of the `local` tier (`privacy.provider_tier_levels`), at least L1.
- Each provider has its own `llm.budget`, exposure budget and ledger entries. `llm.model` and `--model` change the default provider's model only.

The address must be loopback, or private and on the allow-list. A command and an aggregator are refused here, because nobody can check where they pass a payload on. The same is true of a gateway of your own that forwards to a hosted service: do not declare it `local`.

`codekavach privacy explain <file>` says which model reviews a file, and `codekavach doctor` probes both. In the JSON of a scan, `data.provider.on_site` names the local model and `data.llm_usage.on_site` holds its figures. The summary of the scan and the privacy attestation count what stayed on your network and what was sent apart.

### Several models judging each finding

By default one model reviews a finding. You can name up to three further providers that judge it too:

```toml
[llm]
default_provider = "anthropic"
consensus_models = ["lab"]      # entries below; each needs a model of its own

[llm.providers.lab]
kind = "openai-compatible"
model = "qwen2.5-coder-32b"
base_url = "https://gpu.example.org/v1"
trust_tier = "private"

[privacy.egress]
provider_host_allowlist = ["gpu.example.org"]
```

**Every provider on the list receives the same sanitised payload.** So each remote one needs your consent, and has its own ledger entries and exposure budget. The payload is prepared at the strictest level that any of them requires. The privacy attestation states how many providers received each payload.

- When the models agree, that is the verdict, with the lowest confidence of those that decided.
- When one says vulnerable and another one not vulnerable, the finding is undecided and a person has to look. No model outranks another. The report and the finding page show what each one said.
- A finding counts as not vulnerable only when every model that answered says so. It stays in the report either way.
- When a model does not answer, the others still judge, and the finding says which one is missing and why.
- `llm.consensus` sets how many answers each model gives. `llm.budget` limits the scan as a whole, so allow for the extra requests.
- Only the default provider writes the impact and the remediation, and looks for flaws that no rule found.
- At level L0 no hosted provider is asked, so a list with one in it is refused there. Findings that go to `llm.local_provider` only are shown to nobody else.
- In the JSON of a scan, `data.provider.judges` names the further models and `data.llm_usage.judges` holds the figures of each.

This is a setting of your own configuration, not of the project's. On a server, set `CODEKAVACH_LLM__CONSENSUS_MODELS` in its environment; the scan form then names every model that receives code. The reasons are in [ADR-0046](../adr/0046-several-models-judge-the-same-finding.md).

### A provider that is a command

Kind `cli-bridge` runs a program on your machine and takes its answer from what it prints. Use it when a model can be reached only through a command line tool.

> **CodeKavach cannot see or limit what such a program sends, or to whom.** It gives the program a prompt that has passed the egress guard and is recorded in the ledger. The program then runs with your rights and may open connections of its own. The question that asks for consent, `providers list`, the privacy attestation and the report say so. That is why the kind is off until you switch it on ([ADR-0019](../adr/0019-command-line-providers-are-off-by-default.md)).

**Check the terms first.** The vendor of a tool, a subscription or a gateway may forbid that another program drives the tool, or that a client's code is sent through a personal account. CodeKavach cannot know that. By setting the switch you state that you have checked.

In your user configuration, or in a file outside the project that you pass with `--config` (an untrusted project file may neither set the switch nor name a command):

```toml
[llm]
allow_command_providers = true
default_provider = "house_tool"

[llm.providers.house_tool]
kind = "cli-bridge"
model = "house-model-1"
command = ["/opt/house/bin/ask", "--model", "{model}"]   # an absolute path, or a name on PATH
command_allow_env = ["HOUSE_TOOL_TOKEN"]                 # nothing else is passed on
```

- The program reads the prompt from standard input and prints the JSON object that the prompt describes; a fenced block is accepted. It exits with 0. Any other exit code counts as a failed request (`command_failed`), and what it printed is not shown.
- No shell reads `command`. `{model}` stands for the model. Do not write a key into it: other users of the machine can read command lines. Pass the key in a variable that `command_allow_env` names.
- The program starts in an empty private directory, with a private home directory, and sees `PATH`, the locale, the time zone and the variables you name. Variables of CodeKavach (`CODEKAVACH_*`), any other variable from which your configuration reads a secret of the vault or of an integration, and the tokens of code hosts are refused there.
- Up to three run at once (`options.concurrency`). Each passes the guard and gets its ledger entries before it starts, one after the other. After an interrupt no further one is started; what already runs may finish its answer.
- It is ended, with the processes of its group, after `llm.timeout_seconds`, when it prints more than 8 MiB, after it has answered, and when you interrupt a scan twice. A process that it moves into a session of its own is not reached.
- A program that is found inside the project under review is not started.
- Its tier is `public`. If it answers on your own machine or your own server, say so with `trust_tier = "local"` or `"private"`. With `llm.allow_remote = false` only a `local` one is accepted.
- An organisation policy can forbid the kind with `llm.allowed_kinds`, or lock `llm.allow_command_providers` to false.

`codekavach providers test house_tool` sends the fixed test prompt through it.

**Claude Code and the Codex CLI.** `options.client = "claude-code"` or `"codex"` runs the client you installed, against the `base_url` and `api_key` of the entry. CodeKavach chooses the arguments: tools, project files, plugins, hooks, memory and saved sessions are switched off, and your own settings of that client are not read.

```toml
[llm.providers.claude_code]
kind = "cli-bridge"
model = "claude-sonnet-5-6"
command = ["claude"]
base_url = "https://api.anthropic.com"
api_key = "env:ANTHROPIC_API_KEY"
options = { client = "claude-code", reasoning_effort = "medium" }
```

What differs from a provider that CodeKavach talks to itself:

- The client adds text of its own to the request, which the ledger does not show. Claude Code adds its name, the operating system, the path of the empty directory and the date.
- When an answer is cut off, Claude Code asks up to three more times by itself. `llm.budget.max_requests` counts that as one request.
- The Codex CLI takes no output limit, so `max_output_tokens` is refused for it.
- The switches were checked with Claude Code 2.1.357 and Codex 0.180.0. Run `providers test` after you update a client.

### Request settings

These keys may stand in `[llm]` for every provider, or in the `options` table of one provider, which wins:

| Key | Default | What it does |
|-----|---------|--------------|
| `temperature` | not sent | Current reasoning models refuse a request that carries a temperature, so none is sent unless you set one. Ollama gets 0. |
| `max_output_tokens` | 8192 | Room for the answer, hidden reasoning included. An answer cut off at the limit is asked once more with twice the room. |
| `reasoning_effort` | not sent | `none`, `minimal`, `low`, `medium`, `high`, `xhigh` or `max`. A level the provider does not have is refused before anything is sent. |
| `structured_output` (in `options`: `structured_mode`) | `auto` | Pins how the answer's shape is asked for: `json_schema`, `tool` (a strict tool the model may call), `forced_tool` (one it has to call, also for Claude models older than structured outputs), `json_object` or `prompt`. `auto` uses the strongest mode the provider has and the next weaker one when a model refuses it; a mode you set is kept. A mode the provider does not have is refused before anything is sent. The [provider reference](../reference/providers.md) lists the modes of each kind. |

These exist in `options` only:

| Key | What it does |
|-----|--------------|
| `guided_decoding` | For an `openai-compatible` server that compiles the answer schema into a grammar. The schema then carries the limits of each field too, so the model cannot write an answer that is refused for its length or range. `response_format` uses the common request field (vLLM, SGLang), `structured_outputs` the one of vLLM, `guided_json` the one of vLLM before 0.12. |
| `prompt_cache` | For kind `anthropic`: `true` or `false`. Lets the vendor keep the start of the request, the public rubric that all requests of a scan share, in memory for a few minutes, so that it is billed at the lower rate for cached input. The code comes after that part and is never in it. The default is on for `api.anthropic.com` and off for a gateway. |
| `cache_salt` | For an `openai-compatible` server of your own (`trust_tier` `local` or `private`): `true` sends vLLM a `cache_salt`, so that the server reuses a cached prompt prefix only within one scan, or within one project when `privacy.pseudonym.link_mode` is `per_engagement`. Without it, the time of an answer can tell another user of the server that a prompt was seen before. |
| `context_window` | The model's context window in tokens, for a model whose window differs from the adapter's assumption. A prompt that does not fit is not sent. For Ollama it is also the upper limit of `num_ctx`; the default is 32768. |
| `wire_api` | `responses` or `chat`, for `openai`, `openai-compatible`, `litellm`, `xai` and `azure-openai`. |
| `concurrency` | How many findings are reviewed at once, 1 to 16. The default is 3 for a [command](#a-provider-that-is-a-command) and 1 for any other provider. Each command is a process of its own; a vendor's client can take several hundred MB of memory. `CODEKAVACH_LLM_CONCURRENCY` wins over it for one run. |
| `review_limit` | Review only that many findings of a scan, the most severe first; 0 for all. `llm.review_limit` wins over it. No preset sets one. |
| `seconds_per_request` | How long this provider takes for one answer, for the time estimate until a scan has measured it. |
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

Every code finding goes to the model unless you set a limit: `llm.review_limit`, or the choice **Model review** when you start a scan in the dashboard. Before the first request CodeKavach prints the number of requests, the tokens, the cost and the time, so that you can stop a scan that would take too long. The input tokens are worked out from the size of the text and marked as approximate, until a scan with this provider and model has shown how the model counts; no vendor is asked to count, because that would send it the code. The time is the number of requests multiplied by the time one took in the last scan with this provider and model, divided by how many run at once. Without an earlier scan it comes from `seconds_per_request`; the AgentRouter presets set it to what was measured with that gateway. Otherwise the time is given as unknown.

The estimate printed before the first request is an upper figure for the requests that are planned. A second look (`llm.verify`) is counted for the share `llm.verify_share` of the findings, although only some answers call for one. It does not count retries, further context rounds or hidden reasoning, and answers from the cache cost nothing.

### When a candidate was not reviewed

| Code | Meaning | What to do |
|------|---------|------------|
| `llm_review_limit` | The finding is less severe than those within the limit you set. | Raise or remove `llm.review_limit`, or ask for one finding on its page. |
| `llm_budget_exhausted` | A limit of `llm.budget` was reached; the candidate was not sent. | Raise the limit, or review fewer candidates with `llm.review_limit`. |
| `llm_output_truncated` | The answer was cut off, also with twice the room. | Raise `max_output_tokens`, or lower `reasoning_effort`. |
| `llm_prompt_too_large` | The prompt does not fit the context window. It was not sent, or the provider refused it for its length. | Set `context_window` to the model's real window, or use a model with a larger one. |
| `llm_refused` | The model, or a content filter in front of it, declined. | Use another model for this code. Claude models apply safeguards of their own to security topics: finding vulnerabilities in source code is allowed, but an ordinary review can be declined. Anthropic's [Cyber Verification Program](https://support.claude.com/en/articles/14604842) is for organisations whose work this blocks. If you pinned `llm.prompt_version`, remove the pin: older prompts ask for the model's reasoning, which current Claude models may decline. |
| `llm_output_invalid` | The answer did not match the schema, also when asked again. | Use a model with structured output, or another `structured_mode`. |
| `llm_local_unavailable` | The model named in `llm.local_provider` did not answer. No other provider was asked instead. | Start it, or run `codekavach providers test <id>`. |
| `llm_request_failed` | The provider could not be reached or answered with an error. | Run `codekavach providers test`. For a command it says `command_failed` when the program exited with an error, and `command_not_found` when it is not installed. |

### Notices about the model review

Eight things change what the verdicts of a scan are worth, so they are said by the scan command, in its JSON (`data.notices`), on the scan's page and among the limitations of the report:

| Code | Meaning | What to do |
|------|---------|------------|
| `code_findings_not_reviewed` | The model gave no answer about some of the code findings. The message says how many of how many, and why: a limit you set, the privacy level or the never-send policy, code that could not be cut out, a request that was blocked or failed, or a dry run. It also stands in the executive summary of the report. Secrets and dependencies have no code to show and are not counted. | See [when a candidate was not reviewed](#when-a-candidate-was-not-reviewed). |
| `provider_fallback_mock` | `default_provider = "auto"` found no provider it may use, so the mock provider answered. Its verdicts are illustrative. The message names each provider that was passed over and the reason: remote not allowed, commands not allowed, zero retention required, or no key; or that none is configured. `data.provider.fallback_reason` holds it for scripts. | Configure a provider, or name one with `--provider`. |
| `provider_endpoint_refused` | `auto` chose a provider whose host the egress settings do not permit, so every request was blocked. (A provider you name yourself is refused before the scan, with CK-CFG-034.) | Do what the message says: usually add the host to `privacy.egress.provider_host_allowlist`. |
| `model_not_available` | The provider answered that it does not know the model, or does not offer it to your key. Such an answer is not retried. If the model has not answered before, no further candidate is sent. | Set `llm.providers.<id>.model` (or `--model` for one run) to a model your key may use. |
| `client_not_accepted` | The gateway answered that it does not accept CodeKavach as a client. No further candidate is sent. | Ask its support to accept it, or reach it through a [command](#a-provider-that-is-a-command). |
| `key_not_accepted` | The provider answered that the API key is not valid (HTTP 401). If it has not answered before, no further candidate is sent. | Check the key with `codekavach config key status`, and that it belongs to this provider. |
| `provider_no_answer` | Every request of the scan failed for another reason: no connection, a time limit, an error status, or a command that did not run. | Run `codekavach providers test <id>`; it says what is wrong. |
| `response_stored_by_provider` | A Responses API answer said `store: true` although the request asked for `store: false`. | Check the provider's retention terms before you send more. |
| `answers_reused` | Some answers came from the response cache, because the same question about the same payload was answered before. | Nothing; set `llm.cache` to `false` to ask everything again. |

The same places also show `engine_note.<engine>`: what an external engine did not look at, and why (no compilation database, packages that are not restored, results of a SARIF log about files the source does not have).

## Choosing a provider and a level

| Situation | Suggestion |
|-----------|------------|
| Trying the product, a smoke test in CI | `mock` or `replay`. |
| Client code that must not leave the network | `ollama` or another local server at any level from L1 to L4; or L0, at which only a model named in `llm.local_provider` is asked. |
| Most code may go to a hosted model, some may not leave | A hosted default provider, L0 for those paths, and `llm.local_provider` for [their review](#a-model-on-your-network-for-the-strictest-code). |
| Client code, hosted model allowed | A hosted provider at **L3** or **L4**, with the minimum level enforced by organisation policy. |
| Open-source code you own | Any provider at L1 or L2 is acceptable. |

The detection and leakage evaluations ([Evaluation](evaluation.md)) are how to compare a provider and a level on your own labelled code: `codekavach eval detection --provider NAME`.

## What the test button does

`providers test` and the dashboard **Test** button send a tiny fixed prompt through the same egress path as a scan, to confirm the key, the network path and the model name. It sends no project data. Raw error bodies from a provider are never printed, because some echo parts of the request.
