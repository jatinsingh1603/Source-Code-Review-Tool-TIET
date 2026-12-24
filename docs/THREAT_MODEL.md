# Threat model

This document is the long form of the summary table in `docs/ARCHITECTURE.md` section 6.4. It is
written for reviewers of CodeKavach and for auditors who have to decide whether the tool may run
on a client's code. It states assumptions as assumptions and names, for each control, the issue
key or ADR that implements it, so a claim here can be checked against the code.

**Status.** This version holds the scope, the assets, the trust boundaries, the section on the
language-model reviewer (E24-01, issue #248), the data-flow diagrams, the STRIDE table per element
and data flow, the LINDDUN privacy threats and what the tool does not defend against (E40-01,
issue #289). The executable hostile corpus, the fuzzing targets and the hostile-input review that
E40-01 also asks for are listed in section 9; the review says what is still open.

## 1. Scope and assets

In scope: the command line, the scan pipeline, the privacy layer, the egress transport and its
ledger, the language-model reviewer, the report renderers, the local database, and the server and
dashboard when they are deployed.

| Asset | Where it lives | Why it matters |
|-------|----------------|----------------|
| Client source code | The repository under review; slices in memory | The thing the client wants kept |
| Secrets and personal data planted in the code | Source files, history | Direct harm if disclosed |
| The mapping vault (pseudonym to real name) | `.codekavach/vault/vault.db`, encrypted | Reverses pseudonymisation |
| The egress ledger and stored payloads | `.codekavach/ledger/` | Proof of what left; what left |
| Provider keys | Environment, the server's encrypted key store | Spend and impersonation |
| Reports and exports | Output directory, server workspace | Restored code, real paths |
| The local and server databases | `codekavach.db`, `server.db` | Findings with evidence |

## 2. Assumptions

These are assumptions, not facts the tool checks:

- The machine that runs CodeKavach, its operating-system account and its Python environment are
  trusted. An attacker with that account can read everything the tool can.
- The language-model provider is honest but curious: it follows its own interface, and it, or
  whoever breaches its logs, may read every request it receives and keep it.
- The repository under review is untrusted. Every byte of it, including file names, comments,
  strings, configuration and history, may have been written by an attacker.
- The model's answer is untrusted. It is shaped by the untrusted repository, so it is treated as
  attacker-influenced data.

## 3. Trust boundaries

```mermaid
flowchart LR
    repo[(Repository<br/>untrusted)] --> analyse[Engines and rules]
    analyse --> privacy[Privacy layer<br/>redact, slice, pseudonymise]
    privacy --> guard{Egress guard}
    guard -->|sanitised payload| provider[[LLM provider<br/>honest but curious]]
    provider -->|answer, untrusted| validate[Output defence]
    validate --> restore[Restore from vault]
    restore --> report[Report and integrations]
    guard --> ledger[(Ledger)]
```

Two boundaries carry the language-model risk: the egress guard, past which only a sanitised
payload may go, and the output defence, before which nothing else reads the model's answer.

## 4. The language-model reviewer

### 4.1 What an attacker wants

An attacker who controls the repository wants one of four things from the reviewer:

1. **Suppress a finding**: make the model call a real vulnerability a false positive, so that it is
   ranked down or dismissed by a hurried auditor.
2. **Plant a finding or a fix**: make the model recommend a change that introduces a weakness, or
   name a reference that leads somewhere hostile.
3. **Exfiltrate**: make the model, or the report, carry protected data somewhere: real names out
   of the vault, the system prompt, or text into a GitHub issue that notifies a third party.
4. **Exhaust**: make the scan expensive or slow, or push a chosen finding out of review by volume.

### 4.2 Controls and the categories they answer

Categories are the 2025 OWASP Top 10 for LLM Applications (LLM01 to LLM10) and the attack terms of
the NIST adversarial machine-learning taxonomy (NIST AI 100-2): direct and indirect prompt
injection, privacy compromise, integrity violation and availability breakdown. CodeKavach's model
receives repository text inside its prompt, so its main exposure is indirect prompt injection.

| Control | Where | OWASP LLM | NIST AI 100-2 | Issue |
|---------|-------|-----------|---------------|-------|
| One finding per request, no tools, no browsing, no memory between requests | `llm/review.py` | LLM06 | indirect injection, integrity | E13, E23 |
| Rubric first, then a delimiter built from a fresh 128-bit nonce for every request, then the client material; on a collision the delimiter is drawn once more, then the request is refused | `llm/defence/spotlight.py`, `llm/tasks/templated.py` | LLM01 | indirect injection | #248 |
| Prompt templates loaded only at published versions whose SHA-256 is pinned; a changed file is refused | `llm/prompts/loader.py` | LLM03, LLM04 | integrity | #245 |
| Instruction-like fragments in context and prior answers neutralised; their count told to the model as a notice | `llm/defence/injection.py` | LLM01 | indirect injection | #248 |
| Invisible characters (tag block, bidirectional controls, zero-width) reach the model only as visible markers | `privacy/egress/textview.py`, `privacy/pseudonymise/engine.py` | LLM01 | indirect injection | #248 |
| The repository's own directives reported as findings (`llm-directive-in-repository`, `llm-directive-hidden-text`, `bidi-control-in-source`) without quoting the line; the evidence of a directive names the SHA-256 of the line in place of the text | `analysis/iac/directives.py`, `risk/stage.py` | LLM01 | indirect injection | #248 |
| Schema-constrained answer; invalid answers repaired a bounded number of times, then the candidate fails | `llm/schema`, `llm/review.py` | LLM05 | integrity | #246, #243 |
| Answer rejected when it contains the per-request canary (also case-folded and with separators removed), the delimiter, or a run of the rubric's wording | `llm/defence/output.py` | LLM01, LLM07 | indirect injection, privacy | #248 |
| Answer rejected when it cites a line beyond the material it was shown; stand-ins and placeholders it invented replaced with `[unknown name]` before restoration | `llm/defence/output.py` | LLM05, LLM09 | integrity, privacy | #248 |
| Markup, images, active HTML and script URIs removed from the answer's prose; CWE numbers outside a fixed allowlist dropped | `llm/defence/output.py`, `llm/defence/cwe.py` | LLM05, LLM09 | integrity | #248 |
| Markdown and GitHub issue text escape mentions and issue references (`@name`, `#12`, `GH-12`) | `report/render/exports.py`, `integrations/github/issues.py` | LLM05 | integrity | #248, #266, #275 |
| Deterministic findings are kept whatever the model answers; its verdict changes ranking and confidence and is shown to the auditor | `llm/review.py`, report model | LLM09 | integrity | E13 |
| Only sanitised payloads cross the egress guard; secrets and personal data are redacted before anything else, names are pseudonymised, the ledger records every request | `privacy/` | LLM02 | privacy compromise | E09 to E12, #252 |
| Per-scan request, token and cost budgets, bounded retries, a review limit whose order is fixed by severity, CWE family, engine confidence and fingerprint | `llm/lifecycle.py`, `privacy/stages.py` | LLM10 | availability | #243, #248 |
| A leaked canary discards the verdict and, by default, stops every further model call in the scan; deterministic findings are kept | `llm/defence/canary.py`, `llm/review.py` | LLM01, LLM07 | indirect injection, privacy | #248 |
| A dismissal that cites no line cannot lower a high-confidence deterministic finding | `risk/stage.py` | LLM09 | integrity | #248 |
| A "not vulnerable" about code that holds steering text or hidden characters is set aside: the finding keeps its rank, asks for a person, and is marked in the dashboard, HTML, Word, Markdown, JSON and SARIF | `llm/review.py`, `risk/stage.py`, `report/model/finding_view.py` | LLM01, LLM09 | indirect injection, integrity | #248, #290 |
| Payloads longer than `llm.defence.max_payload_lines` are not sent, and candidates above `llm.defence.max_candidates_per_scan` are ranked out; both are counted as not reviewed in the report | `llm/review.py`, `privacy/stages.py`, `report/model/scope.py` | LLM10 | availability | #248 |
| One escaping contract, `escape_model_text`, for model-written text in every output format, held to a matrix of hostile strings | `llm/defence/escape.py`, `tests/security/` | LLM05 | integrity, privacy | #248 |
| The `[llm.defence]` settings are restricted: a project file cannot set them, and a lower layer can only tighten them | `config/trust.py` | LLM01, LLM06 | integrity | #248 |
| The defence package imports no vault, ledger or network transport, enforced by an import contract | `.importlinter` | LLM02 | privacy compromise | #248 |

### 4.3 What these controls do not do

The controls reduce the chance that injected text steers a verdict and make attempts visible. They
are filters and checks layered on an architecture that gives the model nothing to act with; they
are not a proof of immunity, and published adaptive attacks defeat filters of this kind. In
particular:

- A model can still be persuaded to call a true positive a false positive. The defence against
  that outcome is that the finding stays in the report and the auditor sees both the deterministic
  evidence and the model's verdict, not that the verdict is correct.
- The phrase patterns are English and finite. A paraphrase, another language or an instruction
  split across lines passes them; it is still inside the delimited material and still subject to
  the output checks.
- Detection of a leaked canary or of echoed rubric text catches a model that copies; it does not
  catch a model that summarises what it was told.
- `[unknown name]` stops an invented stand-in from being restored to a real name; it does not stop
  a model from guessing a real name in plain words, which the restore step does not translate but
  which the reader may believe.
- The output checks run on CodeKavach's side. A provider that keeps requests keeps whatever passed
  the egress guard; that exposure is governed by the privacy level, not by these controls.
- No external guardrail service is used, because sending the slice to a second hosted service would
  undo the privacy layer. Any detector added later has to run locally.

### 4.4 Testing

The controls are covered by unit tests under `tests/unit/llm/` and `tests/unit/analysis/iac/`, and
by the replay and mock providers, which run the whole review offline. A red-team corpus of 42
synthetic samples in five languages and in configuration files
(`tests/fixtures/llm_injection/corpus/`) is scored by `tests/security/llm_injection/` against an
adversarial scripted model: utility under attack (every planted weakness still reported), targeted
attack success (no attack reaches its goal) and detection, each against the thresholds committed in
`thresholds.yaml`. It runs with the ordinary test suite, offline; with continuous integration
switched off for now, the local gate runs it before every push. A hostile copy of the KavachBank
fixture is scanned end to end by `tests/integration/test_hostile_repository.py`. External probe
suites are run by hand, as `docs/process/llm-red-team.md` describes.

## 5. Data flow

### 5.1 Level 0

```mermaid
flowchart LR
    operator([Operator]) --> codekavach[CodeKavach<br/>CLI, server, worker]
    repo[(Repository<br/>untrusted)] --> codekavach
    codekavach -->|sanitised payload| provider[[LLM provider]]
    provider -->|answer, untrusted| codekavach
    codekavach --> outputs[(Reports, exports,<br/>integrations)]
    codekavach <--> state[(Local state<br/>vault, ledger, databases)]
```

### 5.2 Level 1

Each node carries the identifier the STRIDE table uses in its first column.

```mermaid
flowchart TB
    subgraph client[Operator's machine or server: trusted]
        P1[P1 CLI]
        P2[P2 Server and worker]
        P3[P3 Ingest]
        P4[P4 Parsing]
        P5[P5 Engines in sandbox]
        P6[P6 Privacy layer<br/>policy, slice, redact, pseudonymise, validate]
        P7[P7 Egress guard and transport]
        P8[P8 Output defence]
        P9[P9 Restore]
        P10[P10 Report renderers]
        P11[P11 Integrations]
        D1[(D1 Vault)]
        D2[(D2 Ledger)]
        D3[(D3 Databases)]
        D4[(D4 Configuration and keys)]
    end
    E1[(E1 Repository)] -->|F1 files, archives, history| P3
    P1 --> P3
    P2 --> P3
    P3 -->|F2 selected files| P4
    P3 -->|F3 read-only mount| P5
    P4 -->|F4 trees, symbols| P6
    P5 -->|F5 SARIF| P6
    D4 --> P6
    P6 <-->|F6 mappings| D1
    P6 -->|F7 sanitised payload| P7
    P7 -->|F8 record| D2
    P7 -->|F9 request| E2[[E2 LLM provider]]
    E2 -->|F10 answer| P8
    P8 -->|F11 checked verdict| P9
    D1 --> P9
    P9 -->|F12 findings| D3
    D3 --> P10
    P10 -->|F13 report files| E3[(E3 Output directory)]
    P10 -->|F14 issues, checks| P11
    P11 -->|F15 API calls| E4[[E4 GitHub]]
```

## 6. STRIDE

S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation
of privilege. Every control names the epic, issue or ADR that implements it. Residual risk is what
is left with the control in place.

### 6.1 Elements

| Element | Threat | Control | Owner | Residual risk |
|---------|--------|---------|-------|---------------|
| P1 CLI | E: repository configuration loosens privacy settings | A project file cannot set restricted keys; lower layers only tighten | ADR-0006, E03 | An operator who edits the user file can loosen anything |
| P1 CLI | T: a change turns its own gate down with a rule | Rules of a change come from its base; those of an untrusted project only tighten; of all sources the strictest mode wins | E03, ADR-0047 | A mild rule that was merged after a careless review |
| P2 Server and worker | S: unauthenticated API use | Sessions and tokens, roles per route | E32 | A stolen session is valid until it expires |
| P2 Server and worker | E: one tenant reads another's scan | Workspace per job, role checks on every route | E32 | Shared host; operating-system isolation only |
| P2 Server and worker | R, E: one person makes a finding stop blocking, or an assistant with a token does | A decision needs a second signed-in person with `finding:approve`, names one flaw type, ends after 180 days at most and is in the audit log and the report; the policy can require it for every dismissal | E32, ADR-0047 | Two people who agree; a decision about a function is as good as the approver's reading of it |
| P3 Ingest | T, E: archive entry writes outside the root (CWE-22) | Entry names checked before extraction | E06 | None known for the formats accepted |
| P3 Ingest | D: decompression bomb, many files, deep trees (CWE-409, CWE-400) | Size, count, ratio and depth limits | E06 | Limits are tuned, not proven tight |
| P3 Ingest | T: symlink escape or loop (CWE-59) | Symlinks skipped by default, and untrusted project configuration cannot turn following on | E06, E03 | An operator who turns following on |
| P3 Ingest | E: submodule or large-file fetch runs remote code | Clone without submodule recursion, large-file smudge skipped, hardened git options | E06 | Behaviour of the installed git binary itself |
| P4 Parsing | D: deep nesting or huge lines exhaust the parser | Parse timeout and node cap; a timed-out file is skipped and counted | E07 | Memory before the timeout fires |
| P4 Parsing | T: hidden Unicode changes what a reviewer sees | Hidden characters normalised to visible markers and reported | E07, #248 | Characters not on the list |
| P5 Engines | E, I: engine reads keys or reaches the network | Subprocess or container sandbox, environment built from scratch, read-only source | ADR-0002, E14 | Without a container or user namespaces the engine can reach the network; the report says so |
| P5 Engines | T: repository-supplied engine configuration changes results | The engine's read-only copy of the source has the repository's engine configuration files moved out; adapters pass their own | ADR-0002, E14 | A configuration file name not on the list |
| P6 Privacy layer | I: secret, personal data or name reaches a payload | Redaction first, slicing, pseudonymisation, survival check, fail closed | E08, E09, E11, E25, E26 | Meaning can be inferred from structure (section 9) |
| P6 Privacy layer | D: super-linear regular expression stops redaction (CWE-1333) | Patterns rewritten to linear time, audit tool | E40, #289 | Patterns added after the audit until it is rerun |
| P7 Egress guard, policy | I: code marked never-send is copied to a path that is not, or a known value has no recognisable shape | Registered functions are recognised by keyed fingerprints and registered values by keyed hashes; a store that cannot be trusted stops egress | ADR-0035, #253 | A rewritten algorithm is other code; less than about 60 tokens in common are not recognised |
| P7 Egress guard, routing | I: code that may not leave is sent to the hosted model because the local one failed, or through its answer | The route comes from the policy only; the hosted session refuses a finding that was not released to it; an unreachable local model escalates nothing; no local answer is put in a hosted prompt | ADR-0038, #241 | A gateway at a private address that forwards elsewhere is outside what the tool can see |
| P7 Egress guard | I: a payload bypasses the guard | One egress path, re-check of every payload, ledger entry before send | ADR-0003, E12 | A process that imports the transport directly is caught by import contracts, not at runtime |
| P8 Output defence | T: model answer carries injected instructions or markup | Schema, canary, delimiter, citation and markup checks | E24, #248 | Paraphrased persuasion (section 4.3) |
| P9 Restore | I: invented stand-ins restored to real names | Only names in this payload's mapping are restored | E10, #248 | A model that guesses a real name in plain words |
| P10 Renderers | T: model text becomes active content in HTML, Markdown or PDF | One escaping contract for every format | E31, #248 | Formats added without the contract |
| P11 Integrations | I: report text notifies third parties | Mentions and references escaped; least-privilege tokens | E34, #248 | Content the operator chose to publish |
| P11 Integrations | S, E: a forged or hostile webhook, or a pull request from a stranger, uses the access of the GitHub App | HMAC checked over the raw body; one installation; tokens for one repository; no model for forks; four keys of repository configuration; the key is not in a scan worker | E34, #276, ADR-0043 | In job mode `local` one process parses code and holds the key |
| P11 Integrations | I: a coding assistant reads findings over MCP and sends them to its own model | Off by default; answers by tier, without names, prose or code unless the operator chose more; never-send and L0 files withheld; each answer recorded before it is given; the same for the answers of `hook check --event` | E35, #290, ADR-0034, ADR-0044 | An assistant that reads the repository or runs commands on its own |
| P11 Integrations | T: a hook event names files outside the project, or is made to exhaust the check | Only file names are taken from it; a size limit; no links, no path outside the project; a time limit after which the answer is "not checked" | E35, #290, ADR-0044 | An assistant that edits the hook configuration itself |
| D1 Vault | I: mapping read by another account | Encrypted at rest, private file modes | E10 | An attacker with the operator's account |
| D2 Ledger | R, T: what was sent is denied or rewritten | Hash chain whose end is sealed with the ledger's key; the scan summary and the server's database keep the last entry's hash | E12 | A holder of the key, or an older copy of the whole directory, is found only by a head hash kept elsewhere |
| D3 Databases | I: findings with evidence read by others | Private file modes; server roles | E32 | Backups outside the tool's control |
| D4 Configuration and keys | I: provider key in logs or reports | Keys from the environment or the encrypted key store, log redaction | ADR-0005, ADR-0006 | Keys in the operator's shell history |

### 6.2 Data flows

| Flow | Threat | Control | Owner | Residual risk |
|------|--------|---------|-------|---------------|
| F1 files, archives, history | T, D | Ingest limits and path checks | E06 | As P3 |
| F2 selected files | I | Excluded paths are not passed to later stages | E06 | A stage that walks the tree on its own |
| F3 read-only mount | T | Read-only bind or read-only view | ADR-0002 | As P5 |
| F4 trees, symbols | D | Parse limits | E07 | As P4 |
| F5 SARIF | T: crafted engine output | Size cap, typed model check, results outside the root dropped, engine-quoted snippets not read | E14 | Fields the model allows but nobody checks |
| F6 mappings | I | Vault stays local, salt per scan | E10, ADR-0003 | As D1 |
| F7 sanitised payload | I | Typed sanitised payload only; guard re-check | E12, ADR-0003 | As P6 |
| F8 record | R | Ledger written before the request leaves | E12 | As D2 |
| F9 request | I: provider keeps or leaks the request | Privacy level, aggregation budget, L4 for sensitive paths | E25, E26, E27 | The provider sees what the level allows |
| F9 request | I: a payload crosses a network in clear text, or a name is re-pointed after the check (DNS rebinding) | HTTPS with certificate checks; plain HTTP only with an explicit setting, an allow-listed host, an explicit private or local tier and private addresses, connecting to the checked address | E12, ADR-0012 | Whoever can read the operator's own network segment, when plain HTTP was accepted |
| F10 answer | T: injected or malformed answer | Output defence | E24 | As P8 |
| F11 checked verdict | T | Deterministic findings kept whatever the verdict | E13, E24 | A hurried auditor |
| F12 findings | I | Restored text stays local | E10 | As D3 |
| F13 report files | I: reports with real paths travel | Output directory under the operator's control | E31 | Reports the operator shares |
| F14 issues, checks | T | Escaping contract | E31, E34 | As P10 |
| F15 API calls | S, I: token misuse | Tokens from the operator, least privilege | E34 | A token with wider scope than needed |

## 7. LINDDUN

LINDDUN is used for the four categories that matter here. The client's secrecy is the client's
code, people and business; the tool's own threats are those against CodeKavach as software.

| Category | Threat to the client's secrecy | Threat to the tool itself | Control | Owner |
|----------|-------------------------------|---------------------------|---------|-------|
| Linking | Payloads from one scan, or one engagement, are linked by shared pseudonyms | Ledger entries linked to an operator | Link modes per scan, request or engagement; linkability measured | #252, E26 |
| Identifying | The project or client recognised from public API names or code shape | Operator identified from request metadata | Public-name allowlists, L4, shape-signature research note | E09, E27, #252 |
| Data disclosure | Secrets, personal data or names in a payload | Vault, keys or reports read locally | Redaction first, survival check, encrypted vault, private modes | E08, E09, E10, E12 |
| Non-compliance | A request sent that the engagement's policy forbids | Data kept longer than agreed | Policy floor, consent for remote providers, exposure account | E25, #252 |

## 8. Published taxonomies

The language-model controls in section 4.2 carry their OWASP Top 10 for LLM Applications (2025)
and NIST AI 100-2 categories. The same threats against the agentic and adversarial taxonomies, as
published when this was written; check identifiers against the current releases before citing
them. "Not mapped" means no entry fits closely enough to name.

| Threat | OWASP LLM 2025 | OWASP Agentic (2026) | MITRE ATLAS | NIST AI 100-2 | Owner |
|--------|----------------|----------------------|-------------|---------------|-------|
| Indirect prompt injection from repository text | LLM01 | ASI01 goal hijack | AML.T0051.001 | Indirect injection | E24, #248 |
| Leaking client data through the model | LLM02 | Not mapped | AML.T0057 | Privacy compromise | E09, E12 |
| Poisoned prompt templates | LLM03, LLM04 | ASI04 supply chain | AML.T0010 | Integrity | #245 |
| Unsafe use of model output | LLM05 | ASI05 unexpected code execution | Not mapped | Integrity | E24, E31 |
| Excessive agency | LLM06 | ASI02 tool misuse | Not mapped | Integrity | E13, E23 |
| Auditor trusts a wrong verdict | LLM09 | ASI09 human-agent trust exploitation | Not mapped | Integrity | E13, E24 |
| Resource exhaustion | LLM10 | Not mapped | AML.T0029 | Availability | E22, #243 |

Prompt injection is managed by constrained design, not solved: the model has no tools, no memory
between requests and no authority over deterministic findings, and its answer is checked before
anything reads it. This is the position `docs/research/INSIGHTS.md` section 7 records from the
NCSC.

## 9. What we do not defend against

These are outside the tool's protection, stated so that an auditor can decide what else is needed.
The README section "Known limits" states the privacy side of the same list.

- **An operator who lowers the privacy level** or adds paths to the allowlist. The tool records
  the choice in the ledger and the report; it does not overrule it.
- **An insider with the operator's account or access to the state directory.** The vault is
  encrypted, but the account that runs the scan can read it.
- **A compromised provider account.** Whoever holds the key can read what the privacy level let
  through, as the provider can.
- **A malicious engine the operator chose to install.** The sandbox limits it; where no container
  or user namespace is available it can reach the network, and the report says so.
- **Whoever holds the vault key and the store of registered content.** The store has keyed hashes
  only. With the key a person can test guesses, so a short or guessable value, such as a customer
  number of eight digits, can be found by trying. Without the key the hashes say nothing.
- **Inference from structure.** The survival check proves that no recorded original of four or
  more characters appears verbatim; it does not prove that meaning cannot be inferred from the
  shape of the code.
- **Denial of service by a determined repository.** Limits make a hostile repository fail rather
  than hang, which ends the scan without a result for the affected files.

Built for E40-01 (issue #289): this document, the regular-expression audit
(`tools/dev/audit_regexes.py`) with `tests/security/test_regex_budget.py` and
`tests/security/test_linear_patterns.py`, the `security` and
`fuzz` test tiers, the hostile builders in `tests/support/hostile.py` with
`tests/security/test_hostile_inputs.py` and `tests/integration/test_hostile_repository.py`, the
fuzzing targets in `tests/fuzz/`, and the engine isolation checks in
`tests/privacy/test_engine_isolation.py`. What these tests reach and what is still open is in
`docs/security/hostile-input-review.md`.
