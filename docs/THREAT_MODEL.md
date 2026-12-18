# Threat model

This document is the long form of the summary table in `docs/ARCHITECTURE.md` section 6.4. It is
written for reviewers of CodeKavach and for auditors who have to decide whether the tool may run
on a client's code. It states assumptions as assumptions and names, for each control, the issue
key or ADR that implements it, so a claim here can be checked against the code.

**Status.** This version holds the scope, the assets, the trust boundaries and the full section on
the language-model reviewer (E24-01, issue #248). The data-flow diagrams for the whole system, the
STRIDE table per element and the LINDDUN privacy threats are tracked under E40-01 (issue #289) and
are not written yet; until they are, the summary table in the architecture is the reference for
the parts outside the language-model boundary.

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
