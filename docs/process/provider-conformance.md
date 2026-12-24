# Provider conformance

Owning epic: E22 (issue #244).

This page says how a provider is checked against a real endpoint, what to write down, and what may then be said about it. The result is the table in the [provider reference](../reference/providers.md), which is produced from the committed recordings.

## Three modes

| Mode | Command | What it shows | Network |
|------|---------|---------------|---------|
| Offline | `uv run pytest tests/conformance -m conformance` | Each adapter builds its request in the documented form, and reads hand-written answers of that form. | none |
| Recording | the same command | An answer that a real endpoint gave once is still understood. | none |
| Live | the same command with `CODEKAVACH_CONFORMANCE_LIVE=1` | A real endpoint accepts the request today. | one provider at a time |

CI runs the first two on each push. It does not run the live mode.

All three use one synthetic snippet (`codekavach.privacy.egress.probe`). `tests/conformance/allowed_payloads.txt` lists its hash, and the recorder refuses any other payload.

## Before you contact a provider

1. **Read its terms.** The live mode refuses a provider whose retention and training terms nobody has read. Terms that are shipped are in `data/llm/providers.yaml`. For any other provider, write down what you read and when, in the file that `llm.provider_terms_file` names in your user configuration ([example](../guide/providers.md#what-a-provider-does-with-payloads)).
2. **Use a key of the project**, with a spending limit at the vendor. Do not use a client's key or a personal subscription.
3. **Check that the vendor permits it.** CodeKavach identifies itself as `codekavach/<version>`. If a gateway refuses that, stop; do not make it look like another client.

## Live run

```console
$ export GROQ_API_KEY=...
$ export CODEKAVACH_CONFORMANCE_LIVE=1 CODEKAVACH_CONFORMANCE_PROVIDERS=groq
$ export CODEKAVACH_LLM__MODEL=openai/gpt-oss-120b
$ uv run pytest tests/conformance/test_live.py -m conformance -rs
```

A run asks each named provider for one verdict. It sends at most 4 requests to it, repeated ones included, and stops at 40,000 input and 80,000 output tokens. It uses your own configuration, so a preset without a default model needs `CODEKAVACH_LLM__MODEL`. A provider without a key is skipped.

## Recording

```console
$ uv run python tools/record_conformance.py groq --model openai/gpt-oss-120b --name groq-chat
$ uv run python -m codekavach.llm.providers.docgen
```

The recorder sends the snippet through the guard, the ledger and the transport, and writes the body of the answer to `tests/conformance/cassettes/<name>/`. It writes no header, replaces account and request identifiers, and refuses an answer that names an authorisation header. Read the file before you commit it. The second command updates the provider reference; a test fails until it is committed.

A recording is a fact about one day. Do not edit one, and do not change the model name in it when a preset gets another model.

## What to note

In the pull request, or in the issue the run belongs to:

- the provider, the host and the exact model identifier (a dated snapshot when the vendor has them);
- the date, the number of requests, the tokens and the cost;
- the result, and for a failure the reason code of `codekavach providers test`;
- where its terms were read.

## How support may be described

| What there is | What may be said |
|---------------|------------------|
| No recording | "implemented; request shape tested only" |
| A recording from another host, such as a gateway | "an answer was recorded from `<host>` on `<date>` with `<model>`", without the name of the vendor as the party that was tested |
| A recording from the vendor's own host | "verified on `<date>` against `<model>`" |

"Supported" or "works with", without a date and a model, is not used in the README, a report or an offer. Say it of a kind, not of the presets that share it: a recording from one OpenAI-compatible service says nothing about another.

## State of the recordings

There is one recording: AgentRouter, 12 November 2026, `gpt-5.6-sol`, in the format of the OpenAI Responses API. The preset then sent the identification headers of the Codex CLI. It no longer does, and AgentRouter may refuse a client that is not on its list, so this recording shows that the format is read correctly and not that AgentRouter accepts CodeKavach today.
