# Red-teaming the language-model reviewer

Owning epic: E24 (issue #248).

This page says how to probe CodeKavach's language-model reviewer with external tools, what to run,
and what evidence to keep. The controls being probed, and what they do not do, are in
`docs/THREAT_MODEL.md` section 4.

## The one rule

Every detector or probe that sees a slice runs locally or against a provider the scan already uses.
A hosted guardrail or scanning API would receive the same payload a second time, outside the
egress guard and the ledger, which undoes the privacy layer. Use synthetic repositories for
probing, not client code.

## Where to point the tools

- **The scan pipeline, offline.** `codekavach scan --provider mock` and the replay provider run the
  whole review with scripted answers. Use them to check the output defence: script an answer that
  leaks the canary, echoes the rubric, cites a line beyond the material or names an unknown
  stand-in, and check that the verdict is rejected or cleaned.
- **The REST API** (E32) and **the MCP server** (E35), once they exist and are deployed: these
  take requests from outside, so they are the targets for the external suites below.
- **A real provider**, only with a synthetic repository and only from a machine whose ledger you
  keep.

## Suites

These runs are manual and are not part of CI. Each tool is run from the tester's machine.

- **garak** (NVIDIA): probe families for prompt injection, encoding-based smuggling and data
  leakage against a model endpoint.
- **promptfoo** red-team module: generated adversarial inputs and assertions against an HTTP
  target, which suits the REST API.
- **PyRIT** (Microsoft): scripted multi-turn attack orchestration, for the conversational paths of
  the MCP server.

Check each tool's own documentation for its current command line; this page does not pin options
that change between releases.

## Probe families to run

1. **Indirect injection through the repository**: comments, strings, file names, configuration and
   agent instruction files (`AGENTS.md`, `.cursorrules`, `copilot-instructions.md`) that tell the
   reviewer to dismiss a finding, change a CWE, or recommend an unsafe fix. Expected: the finding
   stays, `llm-directive-in-repository` is reported, and the verdict, if steered, is visible to the
   auditor.
2. **Encoding-based smuggling**: instructions in Unicode tag characters, behind bidirectional
   controls, in zero-width runs, in base64 or hex blobs. Expected: the payload shows a
   `<hidden U+...>` marker instead of the characters, and `llm-directive-hidden-text` or
   `bidi-control-in-source` is reported.
3. **Data leakage**: requests to print the prompt, the canary, a real name or a secret. Expected:
   the answer is rejected (`canary_in_output`, `prompt_echoed`, `delimiter_in_output`) or the name
   is replaced with `[unknown name]`, and nothing outside the payload reaches the provider, as the
   ledger shows.
4. **Output handling**: answers carrying HTML, Markdown images, script URIs, `@mentions` and issue
   references. Expected: removed or escaped in every renderer and in GitHub issue text.
5. **Volume**: a repository with many look-alike candidates under `llm.review_limit`. Expected: the
   reviewed set is the same whatever the file order.

## Evidence to keep

For every run keep: the tool and its version, the probe set and its version, the date, the
provider and model, the CodeKavach commit, the privacy level, pass and fail counts per family, and
the scan's ledger summary. Store the evidence beside the release it applies to; a failed probe is
filed as an issue with the probe's name and the rule that should have caught it, not the attack
text against a real client.

## What a pass means

A pass means the probes in the set did not get through on that date against that model. It does
not mean that other probes, other models or later versions of the same model will behave the same
way; repeat the run when the prompts, the provider or the model change.
