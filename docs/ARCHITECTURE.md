# CodeKavach Architecture

Version 1.0 (2026-09-21). This document is normative for module names, interfaces and invariants. Issues refer to it; change it through an ADR in `docs/adr/`.

## 1. System context

```
                         client environment (trusted)                                   untrusted
 +------------------------------------------------------------------------------+   +--------------+
 |  repo --> ingest --> parsing --> analysis --> candidates                     |   |              |
 |                                                  |                           |   |              |
 |                                                  v                           |   |              |
 |                    privacy layer: policy -> slice -> redact -> pseudonymise  |   |              |
 |                                                  |                           |   |              |
 |                                                  v                           |   |              |
 |                          egress guard + ledger  ==== sanitised payload =====>|==>| LLM provider |
 |                                                  ^                           |   |  (any)       |
 |                                                  | structured verdict  <=====|<==|              |
 |                    restore (vault) <-------------+                           |   +--------------+
 |                          |                                                   |
 |                          v                                                   |
 |        risk rating --> report model --> renderers --> PDF DOCX HTML SARIF    |
 |                          |                                                   |
 |                          +--> integrations: GitHub issues, Projects, checks  |
 +------------------------------------------------------------------------------+
```

A local model (Ollama, vLLM) can sit inside the trusted boundary; policy may then permit lower privacy levels.

## 2. Technology decisions

| Concern | Choice | Reason |
|---------|--------|--------|
| Core language | Python 3.12 | Richest ecosystem for parsing, security engines, PII detection and LLM SDKs |
| Packaging | `uv`, `pyproject.toml`, `src/` layout | Fast, reproducible, lockfile |
| Data models | Pydantic v2 | Validation, JSON Schema export, used for LLM structured output |
| CLI | Typer + Rich | Typed commands, good terminal output |
| Parsing | tree-sitter (`tree-sitter-language-pack`) | One API for all target languages, error-tolerant, fast |
| External engines | Invoked as subprocesses or containers, results normalised through SARIF | Keeps licences separate, engines optional and replaceable |
| LLM transport | Own `LLMProvider` protocol; adapters for LiteLLM, native SDKs, OpenAI-compatible endpoints, Ollama, mock, replay | Provider neutrality without locking into one abstraction library |
| Local store | SQLite (SQLAlchemy 2) for CLI; PostgreSQL for server mode; Alembic migrations | Zero-setup locally, scalable on a server |
| Vault crypto | AES-256-GCM via `cryptography`; key from OS keyring, passphrase (scrypt) or KMS | Standard, audited primitives |
| Server | FastAPI, background workers, SSE for progress | Async, OpenAPI for free |
| Dashboard | React, TypeScript, Vite, Tailwind | Common, large talent pool for student contributors |
| Reports | Jinja2 + WeasyPrint (PDF), docxtpl (DOCX), self-contained HTML, XlsxWriter, Pygments for snippets | Pure Python, templates editable by auditors |
| Quality | ruff, mypy (strict), pytest, hypothesis, import-linter, pre-commit, GitHub Actions | Privacy invariants are enforced by tests and import contracts |
| Logging | structlog; events on stderr as console text or JSON; redaction processor; no telemetry | Structured by design; the processor chain makes scrubbing a fixed step (ADR-0005) |

Rationale: [ADR-0001](adr/0001-technology-stack.md) records the options considered and the consequences accepted for each row; [ADR-0002](adr/0002-external-engines-as-subprocesses.md) does so for external engines.

## 3. Repository layout

```
src/codekavach/
  cli/                 Typer app: scan, report, privacy, providers, vault, config, init, doctor, plugins, sync, eval, selftest, completion (one module per group; conventions in ADR-0008)
  config/              settings models, loader, profiles, key handling
  core/
    models/            Finding, Location, CodeRegion, TaintPath, Evidence, Candidate, Scan, Project ...
    pipeline/          Stage protocol, Orchestrator, RunContext, events, caching, resume
    plugins/           entry-point discovery and registry
    store/             local database and artefact store
    log/               structured logging setup and redaction
    absence.py         which findings say that something is missing, and the places a reader needs to see for them
    resources.py       where the rule packs, sample project, example policies and dashboard are, in a wheel or a checkout
    no_telemetry.py    opt-out environment defaults for third-party tools
  ingest/              sources (path, git, archive), discovery, language detection, filters, safety limits
  parsing/             tree-sitter loader, LanguageSpec, specs/ (per-language LanguageSpec implementations), queries/, symbols, scopes, imports, call graph
  analysis/
    engines/           adapter base class + one module per external engine
    rules/             native rule DSL, matcher, pack loader
    taint/             lowering per language to one IR (lower/; declared types and vocabularies: ADR-0023), def-use, propagation, summaries, framework models
    authz/             access control: routes, guards, owner checks (ADR-0028)
    secrets/           hardcoded-secret findings
    sca/               manifests, advisories, SBOM
    iac/               IaC, container, pipeline configuration
    aggregate/         fingerprints, dedup, correlation, comparison with the base of a change (ADR-0030), baselines, suppressions (ADR-0029)
    decisions.py       the team's approved decisions: which functions they declare (ADR-0047)
    verify/            what a model's answer rests on, and its corrected code, tested on this machine (ADR-0024)
  privacy/
    sanitise.py        one slice through detection, redaction, pseudonymisation and validation
    routing.py         which model may see a finding: the default provider, or only the one on the client's network (ADR-0038)
    context.py         the context rounds: a model's request becomes a new sanitised payload
    policy/            levels, policy-as-code, path overrides, provider trust tiers
    protect/           registered code and values, found again wherever they were copied to (ADR-0035)
    detect/            secret, PII and domain-term detectors used for redaction
    redact/            typed placeholder substitution
    pseudonymise/      identifier classifier, per-language renamers, literal and comment handling
    slicing/           slice strategies and stub generation
    ir/                abstract IR for L4
    vault/             encrypted mapping vault; lifecycle (status, key rotation, destroy, retention), the journal of a key change (ADR-0045) and the optional key-management source
    vault_admin.py     status, rotation and destruction of a vault together with the ledger beside it, for the CLI and the server
    restore/           de-pseudonymisation of model output, slice-to-file line mapping
    assistant_view.py  what a coding assistant may be told about a finding, by tier
    egress/            guard (pre-flight leak checks), ledger (hash chain), seal (the ledger's sealed head), answers (the seal and the scope of cached answers), assistant_answers (the record of what coding assistants were told), transport (the only way out)
  llm/
    providers/         base protocol + adapters
    tasks/             triage, discover, explain, remediate, classify, summarise
    prompts/           versioned templates
    schema/            structured output schemas
    defence/           prompt-injection hardening, output validation
    budget.py cache.py consensus.py
  risk/                CVSS v4.0, OWASP risk rating, matrices, CWE database, taxonomy and compliance mappings
  report/
    model/             ReportDocument and section models
    narrative/         executive summary, methodology, impact narratives
    render/            html, pdf, docx, sarif, json, csv, xlsx, markdown
    templates/
    signature.py       Ed25519 signatures of the integrity manifest and the attestation
  integrations/
    conversation.py    what is said on a pull request, without knowledge of the host
    github/            REST and GraphQL client, issue sync, Projects v2 sync, comments on pull requests, checks,
                       SARIF upload, App webhooks
    mcp/               MCP server: tools, protocol versions, calls that can be cancelled
  server/              FastAPI app, routers, auth, RBAC, workers, DB models, migrations
  eval/                detection harness, leakage harness, datasets, metrics, attacker models
ui/                    web dashboard
extensions/vscode/     VS Code extension
action/                GitHub Action
rules/                 native rule packs (YAML)
data/                  taxonomy mapping tables
fixtures/kavachbank/   deliberately vulnerable sample application with planted secrets and business logic
tests/                 unit, integration, e2e, privacy (property-based)
deploy/                Docker, compose, Helm, air-gapped bundle
tools/                 project tooling that is not part of the shipped package (status reports, board coordinates, release helpers)
docs/                  plan, architecture, ADRs (adr/), threat model, research (research/), process guides (process/),
                       weekly status notes (status/), JSON schemas (schemas/), sample reports (samples/),
                       security reviews (security/)
```

## 4. Pipeline

A scan is an ordered list of stages run by the orchestrator. Each stage implements:

```python
class Stage(Protocol):
    name: str
    requires: frozenset[str]      # artefact keys this stage reads
    provides: frozenset[str]      # artefact keys this stage writes
    def run(self, ctx: RunContext) -> None: ...
```

`RunContext` carries configuration, the artefact store, the event bus, the cancellation token and the budget. Stages are discovered through the `codekavach.stages` entry-point group, so third parties can add languages, engines, detectors, providers and renderers without touching the core.

Default stage order: `ingest`, `parse`, `analyse` (engines, rules, taint, access control, secrets, SCA, IaC; those that do not need each other run concurrently; then, in a scan of a change, `analyse-base` runs them on its base), `aggregate`, `privacy-prepare`, `llm-review`, `restore`, `verify`, `rate`, `report`, `sync`.

Optional stage metadata, the failure policy, caching and the threading model are specified in docs/adr/0007-pipeline-contracts.md. The behaviour is documented in docs/reference/pipeline.md, and docs/reference/writing-a-stage.md is the guide for stage authors.

### 4.1 Access control

`analyse-authz` finds who may call each web route and who may see the record it names ([ADR-0028](adr/0028-access-control-is-analysed-on-its-own.md)). It reads the lowered functions of the taint stage. `extract.py` lists the routes with the entry-point catalogues and collects what stands in front of each: decorators, dependencies, class settings, routers and what they are mounted on, application middleware. `guards.py` decides whether each of these can turn a request away, by its code or by the catalogue `access-control.yaml`. `asked.py` follows the branches of a guard with the path and the method of one route, so that a guard for `/admin` counts for the routes below it only, and `bases.py` puts the base classes of a view in the order Python asks them. `flow.py` summarises each function once: what it looks up, what it compares and what it returns, across calls; `selects.py` tells the arguments that select a record from the values that are written into it. `ownership.py` applies the summaries to one route and asks whether the record that an identifier of the request names is compared with the caller. `decide.py` turns the answers into the five `authz.*` rules and into the access-control map (`authz.map`).

The map holds route texts, handler names and guard names. It is raw client data like the slices: it is shown in the dashboard and in the report, no LLM stage may read it, and no integration gets it. With the `authz` task on, the model is asked about the unclear routes in stand-ins (section 7.3).

## 5. Core data model (summary)

| Model | Purpose | Key fields |
|-------|---------|------------|
| `Location` | A place in the client's code | `path`, `start_line`, `end_line`, `start_col`, `end_col`, `symbol` |
| `TaintPath` | Ordered steps from source to sink | `steps: list[TaintStep]`, each with `Location`, `role` (source, propagator, sanitiser, sink), `note` |
| `Candidate` | Output of deterministic analysis, input to the privacy layer | `id`, `rule_id`, `engine`, `cwe`, `locations`, `taint_path`, `engine_severity`, `fingerprint` |
| `CodeSlice` | Minimal code context for a candidate | `segments` (file, line ranges), `stubs`, `strategy`, `token_estimate` |
| `SanitisedPayload` | What the LLM may see | `text`, `level`, `placeholders`, `pseudonym_count`, `line_map`, `payload_hash` |
| `LLMVerdict` | Structured model answer in pseudonym space | `is_vulnerable`, `confidence`, `cwe`, `reasoning`, `impact`, `remediation`, `needs_context` |
| `Finding` | Final, restored, rated result | `id`, `title`, `severity`, `cvss4_vector`, `cwe`, `owasp`, `compliance`, `locations`, `evidence`, `impact`, `likelihood`, `remediation`, `references`, `status`, `provenance` |
| `EgressRecord` | One ledger entry | `seq`, `timestamp`, `provider`, `model`, `level`, `payload_hash`, `prev_hash`, `entry_hash`, `token_counts`, `candidate_id` |

All models are Pydantic v2, frozen where practical, and export JSON Schema into `docs/schemas/`.
Field-level detail, conventions and extensions to this table are recorded in ADR 0009 ([adr/0009-domain-model-conventions.md](adr/0009-domain-model-conventions.md)); the [domain model reference](reference/domain-model.md) explains how the models fit together.

## 6. Privacy layer

### 6.1 Levels

| Level | Transformation | Typical use |
|-------|----------------|-------------|
| L0 | Nothing leaves. Only local engines, or the model named in `llm.local_provider` ([ADR-0038](adr/0038-a-local-model-reviews-what-may-not-leave.md)) | Air-gapped |
| L1 | Secrets and PII replaced by typed placeholders | Trusted local or private model |
| L2 | L1 + identifiers, literals and comments pseudonymised | Private cloud tenancy |
| L3 | L2 applied to the minimal slice only (default) | Public LLM APIs |
| L4 | No code; abstract data-flow facts and questions | Crown-jewel paths |

Policy resolves the effective level per file path and per provider trust tier. The stricter of the two wins. A `never-send` rule on a path overrides everything.

### 6.2 Processing order for one candidate

1. **Resolve policy** for every file the candidate touches.
2. **Slice.** Before anything is cut, the policy engine compares the functions of each file it is asked about with the registered code (`privacy/protect/`); a file with a copy is treated like one that is never sent, or as L4, in the slice, its stubs, the context rounds, discovery and the route tables alike ([ADR-0035](adr/0035-registered-content-is-kept-back-wherever-it-is.md)). `StrategySelector` (`privacy/slicing/select.py`) picks the richest strategy whose inputs exist, in this order: the taint-path slice (needs a `TaintPath`; each step, the statements that define what it reads and every control ancestor, up to `privacy.slice.callee_depth` function hops, then stubs), the backward slice from the sink (def-use chains up to `privacy.slice.defuse_depth`), the enclosing function, and the sink window. The slice records its `strategy` and, when a richer one was skipped, the first reason (`fallback_reason`); a `recall` record counts the path steps and def-use predecessors found against those included. A finding that says something is missing (`core/absence.py`: no check of the caller, no encryption, no validation) gets no backward slice, because what its line depends on leaves out what the function goes on to do; it gets the whole function, the handler of the route when that stands elsewhere, and the decorators and signatures of up to three routes that have the check ([ADR-0032](adr/0032-findings-about-something-missing-show-the-whole-function.md)). A `hotspot` candidate is cut with `purpose = discover`, so discovery output is budgeted and reported apart from triage. Replace out-of-slice callees with signature-only stubs. Enforce a token budget; when a path slice is over budget the statements furthest from the sink go first and the candidate's statement and its control ancestors never do. Every language with a grammar can be sliced (Python, JavaScript, TypeScript, Java, Go, C#, C, C++, PHP, Kotlin, Ruby); what differs between them is one table each in `privacy/slicing/languages.py`. A stub says when its function reads or changes stored data. A preprocessor conditional inside a function, an `else if` chain, a `try`, a `switch` and a heredoc are taken whole, and a PHP slice opens or closes its own `<?php` tag. Outside Python, JavaScript and TypeScript a stub is the declared header with every string replaced, and says "effects_unknown". A configuration file (YAML, JSON, TOML, XML, properties, Dockerfile, Terraform) and an SQL file have no tree here and are cut by lines (`strategies/structured.py`, [ADR-0036](adr/0036-configuration-files-are-sent-word-by-word.md)). A candidate that cannot be sliced is not sent and keeps its reason: `privacy_slice_failed` (a secret or a dependency has no code to send), `privacy_slice_language` (a kind of file that is not prepared, such as a log, or a configuration file at L4) or `privacy_slice_unavailable` (no usable slice).
3. **Redact.** Run secret, PII and domain-term detectors on the slice. Replace hits with typed placeholders such as `<SECRET:aws_access_key:1>` or `<PII:email:2>`. The type is preserved because it is evidence of CWE-798 or CWE-359; the value is not. At L2 and L3 a domain term that lies wholly in names step 4 replaces gets no placeholder, because half a name is not code and the slice could not be renamed; nor does one in a loop label, the tag of a heredoc or the path of an `#include <...>`, which step 4 replaces too, and a public name that holds a term is replaced like a name of the client. The guard searches the result for the term in step 6. A placeholder keeps the line breaks of the value it replaces (a PEM key of 27 lines becomes one placeholder and 26 empty lines), so every line after it keeps its number, the line map stays right and the candidate is still reviewed; how many lines the value had is disclosed, its text is not. A secret that no assignment names (an `ENV` line, a flag of a command, a comment, a column of an `INSERT`) is found by the words beside it (`secret.context`), which hides and does not report. Key lines whose BEGIN line is outside the slice are redacted too (`secret.fragment`): base64 lines that end at an END PRIVATE KEY line, and two or more consecutive base64 lines of one width (any from 40 to 512 characters), also in comments or one literal per line, or one unbroken run of more than 512. The last two forms also take certificates and embedded images, so the secret scan does not report it as a finding; the guard scans for both forms again in step 6.
4. **Pseudonymise.** Classify each identifier as *internal* (rename) or *public* (keep): language keywords, builtins, standard library and well-known third-party API names are kept because sources, sinks and sanitisers must stay recognisable. Internal identifiers are renamed to role-preserving tokens (`fn_1`, `cls_2`, `var_3`, `param_4`, `field_5`, `mod_6`, `const_7`); an internal name that a file imports and calls takes the kind of what it calls (`fn`, or `cls` when written in PascalCase), so it has one token in the slice that imports it and the slice that defines it. The receiver of a Python method stays in clear: the first parameter of a function defined directly in a class body, when it is spelled `self` or `cls` and the function is not a `@staticmethod`, keeps its name (rule `receiver`), so a reviewer still sees which values are the instance. Position and decorator decide whether a parameter is a receiver; the conventional spelling only decides that the name may be disclosed, so a receiver spelled after the client is still renamed to `param_N`, and a plain or nested function with a parameter called `self` is renamed. String literals keep their security-relevant shape (SQL skeleton, format specifiers, path separators, published URL schemes) while domain words are replaced. An escape sequence that writes a letter, a digit or a byte of a text or key (`\u092e`, `\x6d`) is replaced by the escape of `x` in the same form; one that is a control character or punctuation stays. A member called on a module, a class or the object itself is renamed when the payload holds the project's own definition of it: `accounts.close(conn, id)` carries the token of the project's `def close`, while `conn.close()` on an object of unknown type keeps the public name (`privacy/pseudonymise/project.py`). A slice whose budget left no room for its imports gets one short line for each public package it uses, written from the package and its names alone (`privacy/slicing/public_imports.py`), so `sqlite3.connect` never reads as a call on a variable of the client. A name in a string (`getattr(x, "name")`, a subscript key that is also an identifier) takes the token of the name, also when its definition is outside the payload. A query built in pieces (`"SELECT a FROM " + t + " WHERE id = '" + x`, an f-string, a template literal) is classified from the joined text of its pieces and every piece is shaped as SQL; a lone piece is SQL when it starts with a clause keyword (`where`, `and`, `or`, `set`, `on`, `having`), a column and a comparison. A sentence that only contains `where` stays natural text. On the 50,289 string literals of this repository the lone-piece rule changed 17 literals to SQL: 15 are query pieces and 2 are not (`set PYTHONUTF8=1`, `or CODEKAVACH_PROFILE=`), a false-positive rate of 0.004 %; a wrongly shaped literal keeps its keyword and replaces its words, so it loses no protection. Comments and docstrings are removed. Text that is none of these (a heredoc tag, a loop label, a `#region` title, the page around PHP code, the lines after Ruby's `__END__`, the path of an `#include <...>`) goes through `privacy/pseudonymise/residue.py`, which reads every leaf of the tree that no other step covered and keeps public words only. An import path of a public code host keeps the host (`github.com/file_1/file_2`). A configuration file or SQL is rewritten word by word instead (`pseudonymise/structured.py`): a word stays only when it is on the public list `data/structured_words.toml`, a key is shown as `key_4`, a table as `tbl_2`, a column as `col_7`, and a last pass over the text refuses it when any other word is left.
5. **Validate.** Re-parse the pseudonymised slice; the AST must be isomorphic to the original slice's AST modulo leaf text. A configuration file has no AST; its lines, its placeholders and its closed vocabulary are checked.
6. **Guard.** The egress guard scans the final payload for residual secrets, for any original identifier recorded in the vault, for domain dictionary terms, and checks size and aggregation budgets. Any failure blocks the request (fail closed).
7. **Record.** Append an entry to the hash-chained ledger and store the payload locally so the client can audit exactly what left.
8. **Send** through the egress transport to the configured provider.
9. **Restore.** Replace pseudonyms in the verdict with original names, map slice lines back to file lines, and validate the structured output.

### 6.3 Invariants (enforced by tests and import contracts)

- **I1 Single egress.** Only `codekavach.privacy.egress.transport` opens connections to LLM endpoints. `codekavach.llm.providers` builds requests but cannot send them without an `EgressTicket` issued by the guard. An import-linter contract and a socket-blocking test enforce this. A provider of kind `cli-bridge` is a program instead of an endpoint: `codekavach.privacy.egress.command` starts it with the same ticket and the same ledger entries and hands it the guarded prompt only, but what that program then sends is outside CodeKavach's control. The kind is off until the operator sets `llm.allow_command_providers` ([ADR-0019](adr/0019-command-line-providers-are-off-by-default.md)).
  A provider with an `identity` table is signed in to its cloud by `codekavach.privacy.egress.identity`, which is given no payload and writes each connection down first ([ADR-0003 exception](adr/ADR-0003-exception-cloud-sign-in.md)).
  Rationale and exception procedure: [ADR-0003](adr/0003-single-egress.md).
- **I2 No raw code in LLM modules.** `codekavach.llm` accepts `SanitisedPayload` only, never `CodeSlice` or file contents.
- **I3 Vault locality.** Vault contents are never logged, never included in reports sent to integrations, and never serialised outside the vault module.
- **I4 Fail closed.** An exception in any privacy step aborts the request for that candidate; the candidate is still reported from deterministic evidence. A store of registered content that is damaged, foreign or left behind stops every request of the scan ([ADR-0035](adr/0035-registered-content-is-kept-back-wherever-it-is.md)).
- **I5 Determinism.** With the same scan salt, the same input yields the same pseudonyms, so responses can be cached and experiments reproduced.
- **I6 Completeness.** Property-based tests assert that no vault key (original identifier, literal or secret) of length four or more appears in any ledger payload, except names on the public allowlist.

**Vault lifecycle (E10-03).** `vault_info` reports from the unencrypted header and table counts and does not unlock the vault. `rotate_key` re-seals the data key under a new master key (header only), or also replaces the data key and re-encrypts every record; both work on copies. The egress ledger is sealed under the same key source, so `privacy.vault_admin` moves its key in the same change. A journal beside the vault says how far a change got; whoever opens the vault or the ledger next finishes it or takes it back, so one key opens both ([ADR-0045](adr/0045-a-change-of-the-vault-key-is-journalled.md)). `destroy` removes the vault file and its key entry and requires a confirmation token; once the key is gone the data is unreadable, but copies of the file or of a service-held key outside this machine are not reached, and the result says so. `privacy.vault.retention_days` deletes the mappings of older scans when a scan starts (before the vault is opened for the new scan), so the pseudonyms of a deleted scan cannot be restored and a report of that scan can no longer be de-pseudonymised; the header and the scan salt are kept. The key-management key source is the one non-LLM network path of the vault, granted by [ADR-0003 exception](adr/ADR-0003-exception-kms.md); it is off by default and refused in the `airgapped` profile.

### 6.4 Threat model (summary; full version in `docs/THREAT_MODEL.md`)

| Adversary | Capability | Goal | Defence |
|-----------|------------|------|---------|
| Honest-but-curious LLM provider, or whoever breaches its logs | Sees every payload, across time | Recover secrets and PII | Redaction before anything else; guard re-check; canary tests |
| Same | Same | Reconstruct business logic or recognise the client | Slicing, pseudonymisation, literal generalisation, aggregation budget, L4 for sensitive paths; leakage measured in E37 |
| Same | Runs identifier-recovery models | Recover meaningful names | Role-only pseudonyms; measure recovery rate; optional structure perturbation |
| Malicious repository content | Text in code, comments, strings, file names | Prompt-inject the reviewer, exfiltrate the vault, suppress findings | Comment and string neutralisation, structured outputs, output validation, no tool access for the model, deterministic findings never dropped on the model's say-so |
| Malicious or compromised engine | Code execution during scan | Read the repository or keys | Engines run sandboxed with no network and read-only mounts |
| Insider with ledger access | Reads stored payloads | Learn what was sent | Ledger payloads encrypted at rest; access audited |

## 7. LLM layer

```python
class LLMProvider(Protocol):
    id: str
    capabilities: ProviderCapabilities          # structured output, tool calling, context window, local
    def prepare(self, task: ReviewTask, payload: SanitisedPayload) -> PreparedRequest: ...
    def parse(self, raw: RawResponse) -> LLMVerdict: ...
```

Sending is done by the egress transport, not by the provider. An adapter is built from the effective request settings (the provider's options, then `llm`), refuses a prompt that does not fit the context window, and can rebuild a request once after the provider refused a setting or cut the answer off; the rebuilt request passes the guard and the ledger like any other. Adapters: LiteLLM, Anthropic, OpenAI, Google Gemini, xAI, AWS Bedrock, Azure OpenAI, Ollama, generic OpenAI-compatible (vLLM, SGLang, LM Studio), `mock` (deterministic, for tests and for runs without a key), `replay` (recorded cassettes, for CI), and a command line bridge (`cli-bridge`), which runs a program of the operator, off by default ([ADR-0019](adr/0019-command-line-providers-are-off-by-default.md)).

Review tasks: `triage` (true or false positive with reasoning), `discover` (find issues in a function no rule flagged, section 7.3), `explain` (impact narrative), `remediate` (guidance and a secure example in pseudonym space), `classify` (CWE), `authz` (routes and guards), `summarise` (executive summary from aggregated, non-code facts). A task may answer `needs_context`; the privacy layer then builds a wider payload, which goes through the same guard (section 7.1).

### 7.1 Context rounds

A model that cannot decide names what it still needs to see: the body of a function (`callee_body`), the callers of a function (`caller`) or a type (`type_definition`), up to three pieces per answer. At most two call sites are shown, route handlers and other entry points first; they come from the call graph for Python, JavaScript and TypeScript and from the name of the function in the other languages, where a name that more than two files define finds none. The review stage hands the request to an opaque callable it got with its egress session (`codekavach.privacy.stages.open_review_session`) and receives a new `SanitisedPayload` or nothing. The privacy package does everything in between (`codekavach.privacy.context`):

1. A name the payload does not show is refused before the vault is asked about it.
2. The policy of every file is checked on its own. A file that is never-send, at L0, or under a rule stricter than the level of the candidate is refused, never sent at the weaker level.
3. The exposure budgets of the scan, the engagement and the provider are checked for the wider slice.
4. The first slice and the added code become one slice, and that slice goes through detection, redaction, pseudonymisation and validation from the start. Its payload has its own hash and its own line map; nothing is added to a payload that exists.
5. The new mappings are stored and the disclosure is recorded before the payload is returned, so the guard scans the next request against the new names too.

Each round is one more request, with its own guard decision and its own ledger entry. `privacy.slice.max_needs_context_rounds` caps the rounds per candidate (default 2, 0 turns them off). When the cap is reached or nothing can be given, a model that is still undecided is asked once more to decide with what it has, and may abstain. The model is told only that no further context is available, never why. A verdict that is already decided with high confidence starts no round. The report, `privacy inspect` and the attestation show the rounds.

Deterministic findings are never discarded because a model disagrees. The model's verdict changes confidence and ordering and is shown to the auditor.

### 7.2 Votes and the second look

`llm.consensus` asks the first question several times. `llm/consensus.py` combines the answers: the majority of the answers that decide wins, a tie decides nothing (`llm.consensus_tie`), the confidence is the lowest one on the winning side, and a CWE is kept only when that whole side named it. An answer already given is kept when a later request is blocked or fails.

`llm.verify = "auto"` then asks once more when the outcome is a dismissal of a finding of medium or higher severity, a dismissal of a complete taint path, or any answer with low confidence. The request carries the same sanitised payload and one fixed extra paragraph that argues the other side, so nothing further is disclosed; it passes the guard, the ledger and `llm.budget`, and `llm.verify_share` caps how many findings get one. A dismissal stands only when the second answer repeats it and cites a line. Otherwise the finding is undecided, keeps its deterministic rating and asks for a person. When the second look could not be made, the first answer stands and the finding says that it was left out.

The engine's severity decides whether to ask and is never part of a prompt, because it would anchor the model. Every answer is recorded on the finding (`provenance.llm_reviews[].consensus`) with its own ledger entry. No vote and no second look can remove a finding.

`llm.consensus_models` names further providers that judge the same findings. `llm/stages.py` reviews with one provider after the other, each through its own egress session, and `consensus.across_models` combines what they decided. Models that contradict each other decide nothing, and the finding shows both. The payload is prepared once, at the strictest level of all recipients ([ADR-0046](adr/0046-several-models-judge-the-same-finding.md)).

### 7.3 Discovery

With `discover` in `llm.tasks` the model also looks where no rule fired ([ADR-0021](adr/0021-discovery-is-asked-for-and-kept-apart.md)). `analyse-taint` publishes the functions an entry point reaches (`taint.reachable`). `privacy-prepare` plans the most exposed of them that no code finding covers (`privacy/slicing/discovery.py`), up to `llm.discovery_limit`, and prepares each like any other slice, after all findings and within the same exposure budgets. `llm-review` asks about them last, then asks one question about each issue the model names, over the same payload (`llm.discovery_verify`). `restore` turns the pseudonyms and line numbers back.

The result is the artefact `discovery`. It has its own section in the reports, says whether the model stood by each issue, and is never a finding: no gate, score or baseline reads it. Discovery is off by default because it discloses code that no finding asked for, and a scanned project's own configuration cannot switch it on.

With `authz` in `llm.tasks` the model is also asked about routes whose guard the access-control analysis could not verify ([ADR-0028](adr/0028-access-control-is-analysed-on-its-own.md)). `privacy-prepare` turns the unclear rows of one router into a table of stand-ins and fixed words (`privacy/route_map.py`, level L4), for at most `llm.authz_groups` routers and never when policy withholds one of the files behind them. A change scan asks only about routes that were read from a changed file. `llm-review` sends one request for each table, last of all. `restore` finds the routes again from its own record, compares each answer with what the analysis found and adds it to the artefact `discovery`.

### 7.4 The check of an answer

`verify` (`codekavach.analysis.verify`, [ADR-0024](adr/0024-answers-are-checked-against-the-code.md)) runs after `restore` and before `rate`, on this machine only: it makes no request, writes no ledger entry and tells the model nothing. It asks two questions about each answer.

**Does the reason hold?** The lines the answer cites must be in the code the model was shown. A sanitiser or guard that a dismissal names must be at the line it gives, on the way from the untrusted value to the dangerous call, and either in the catalogue for this kind of flaw or able to reject a value for what it is (a test that a value is there, is text or has a length does not count). When the finding says that something is missing, a dismissal also needs an answerer who saw the whole function: a call in it, or a use of one of its parameters, that was cut away makes the dismissal fail. A dismissal that fails is set aside: `rate` treats the answer as undecided, so the finding keeps the rank the engines gave it and asks for a person. A confirmation that fails is marked "rationale not supported".

**Is the flaw gone from the corrected code?** The rule that reported the finding runs on the example, in memory, under the limits of the analysis. The result is one of three sentences: the same rule no longer fires on this example, the same flaw is still present (the example is then left out), or it could not be checked, with the reason. No wording claims that a correction is right.

The result is the artefact `verdicts.checks` and, on the finding, `provenance.llm_reviews[].check`. When the stage fails as a whole, every dismissal is set aside and everything else is rated as if it had not run.

## 8. Risk rating and reporting

Every finding carries: CWE id, OWASP Top 10 category, ASVS requirement, CAPEC pattern where known, CVSS v4.0 vector and score, likelihood and impact on a five-by-five matrix, and compliance clauses (PCI DSS, ISO 27001, NIST SSDF, RBI and SEBI guidance). Mapping tables live in `data/` with their sources recorded.

A finding also has a mode: `monitor` (reports only), `comment` (also at the pull request) or `block` (also fails the gate). It comes from ordered `[gate]` rules of the organisation policy, the operator and the project, of which the strictest counts, else from `scan.fail_on`. A decision that two people of the team made, about one flaw type and until a set day, lowers it by one step. Neither changes severity or status, and no finding leaves the reports ([ADR-0047](adr/0047-gate-rules-and-team-decisions.md)).

The report model follows the structure used by professional audit firms: cover and document control, executive summary, scope and approach, methodology, risk rating method, summary of findings, detailed findings, remediation roadmap, privacy attestation (what left the environment, proven by the ledger), appendices (tools and versions, files reviewed, coverage, limitations). Renderers consume one `ReportDocument`, so every format stays consistent.

## 9. Integrations

`integrations.github` offers: SARIF upload to code scanning, check runs and pull-request annotations, **issue sync** (one issue per finding, fingerprint marker for idempotency, labels for severity and CWE, closed automatically when a later scan no longer reports it) and **Projects v2 sync** (add items, set Status, Severity and Sprint fields). Issue creation is rate-limited and resumable. There is no automatic code fixing.

The GitHub Action installs the CLI on the runner (ADR-0041). The [GitHub App](deployment/github-app.md) is a part of the server: it accepts signed webhooks, fetches each commit with a token for one repository, runs it as an ordinary scan and answers with a check run and comments; it keeps the schedule too ([ADR-0043](adr/0043-one-server-serves-one-installation-of-its-own-app.md)). The VS Code extension and the MCP server call the CLI on the same machine. What the MCP server tells a coding assistant may reach another model, so it relays only the recorded answers of `findings --audience assistant` ([ADR-0034](adr/0034-an-answer-to-a-coding-assistant-is-a-disclosure.md)).

### 9.1 Command line contract

Integrations that wrap the CLI rely on its exit codes and its JSON output. Both are decided in [ADR-0008](adr/0008-cli-conventions.md); the full table with examples is in [reference/exit-codes.md](reference/exit-codes.md).

| Code | Name | Meaning |
|---|---|---|
| 0 | `OK` | Completed; nothing at or above the threshold |
| 1 | `FINDINGS` | Completed; what the command checks has problems at or above the threshold |
| 2 | `USAGE` | Cannot be carried out as invoked: usage, configuration, input, or an incomplete installation |
| 3 | `PRIVACY_BLOCK` | A privacy control refused the operation |
| 4 | `INTERNAL` | Defect or unexpected failure |
| 130 | `CANCELLED` | Interrupted by the user |

At the end of a command the most severe code wins: 4 over 3 over 1 over 0.

`--json` yields exactly one versioned envelope on stdout (`schema_version`, `codekavach_version`, `command`, `ok`, `exit_code`, `data`, `warnings`, `errors`); findings and code snippets are not part of it.

`--offline` means that this invocation opens no connection to anything outside the machine; it does not change `privacy.level`.

## 10. Evaluation

- **Detection harness:** OWASP Benchmark, Juliet, CVE-derived datasets; precision, recall and F1 per CWE, per language, per privacy level, per model; baselines are engines only, and the LLM on raw code.
- **Leakage harness:** canary secrets, PII and business terms that the tool was not told of (must be zero), identifier recovery (heuristic and by a model), domain inference scored against ground truth, reconstruction, slice re-assembly and re-identification among public projects ([attackers](eval/ATTACKERS.md)); the same steps over an outside benchmark of marked code. Output is a privacy score per level that also appears in the report's privacy attestation.

## 11. Configuration

Decided in [ADR-0006](adr/0006-configuration-layering-secrets-and-trust.md); `codekavach.config` implements it (E03).

Configuration is TOML 1.0: the project file `codekavach.toml`, the user file `config.toml` and the organisation policy `policy.toml`. Precedence, lowest to highest:

```
defaults < user config < project config < profile < CODEKAVACH_* env < CLI flags     then: organisation policy (reject or clamp)
```

- **Secrets are references.** A setting names a secret as `env:NAME`, `keyring:SERVICE/USERNAME` or `file:/absolute/path`. Plaintext values are refused in every layer (E03-19), and resolution is lazy, returning `SecretStr` (E03-18).
- **Strictness order.** Floors and "the stricter wins" use `L1 < L2 < L3 < L4 < L0`. The order is by strictness, not by the digit in the name; `PrivacyLevel` implements it (E02-04, E03-04).
- **Project configuration may tighten but not loosen.** It is semi-trusted, because in CI it is written by the change under review. Unless the project is explicitly trusted, it cannot lower privacy settings or set endpoints, execution paths, secret references, providers, plugin allow-lists or integration targets (E03-25, E03-26).
- **Organisation policy** is a constraint set applied after merging. It can reject or clamp but not loosen. Several policies apply cumulatively, and a policy that cannot be read or verified aborts the run (E03-28 to E03-31).
- **No off switches.** No key disables the egress guard, the ledger or redaction. Consent to remote egress is a per-user state, not a setting (E05-13).
- **Offline.** Loading configuration opens no connection and reads no `.env` file (E03-44).
