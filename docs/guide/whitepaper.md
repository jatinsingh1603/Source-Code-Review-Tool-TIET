# Privacy-preserving LLM code review: the approach

A short whitepaper on how CodeKavach lets an organisation use a large language model (LLM) to review its source code without handing the code over. It states the threat model, the design, what is measured and, plainly, what is not solved.

## 1. The problem

An LLM can reason about a vulnerability in ways a pattern-matching scanner cannot: it can see that a value is validated in one function and not in another, explain impact in the language of the business, and suggest a fix. But source code is the business. It holds pricing, risk and fraud logic, partner integrations, and too often credentials and customer data in fixtures. A bank, a hospital or a product company cannot paste that into a third party's service, and a promise of good behaviour from a provider does not change that.

Two obvious answers fail. Keeping everything local with conventional static analysis is safe but noisy and shallow. Sending everything to the model with a contract is deep but leaks by design.

## 2. Threat model

The adversary is an **honest-but-curious model provider**: it follows the protocol, but it keeps what it receives, may correlate requests across a project, and may be breached later. It sees every request. It does not see the client's machine, the vault, the project tree or the ground truth.

What we want to protect, with the most firmly protected first:

1. **Secrets and personal data** (keys, passwords, tokens, identity numbers, contact details). What a detector recognises is replaced at every level, and a request that still contains a recorded value is blocked. A detector can miss a value of an unusual form; from L2 up, texts and comments are replaced whether a detector recognised something in them or not.
2. **Business terms and names** (identifiers, string literals, comments, domain words). From L2 up they are replaced, and a request that still contains a recorded name or a listed term is blocked. At L1 only the terms you list and those the tool recognises are replaced.
3. **Business logic** (what the code does). Aim: disclose as little as the question needs, and measure what remains.

Out of scope: an attacker on the client machine, a malicious user with legitimate access, and the content of the report once it is delivered.

## 3. Design

The heavy lifting is local. Deterministic engines, secret detection, dependency analysis and a taint engine find **candidates**. Only then does the privacy layer prepare, for each candidate, a payload for the model.

1. **Redact.** Secrets and personal data are replaced by typed placeholders (`<SECRET_1>`, `<EMAIL_2>`). The original values go into a local, encrypted **vault** and are never written anywhere else.
2. **Slice.** Only the smallest code needed to judge the candidate is cut out: the enclosing function, or the path from source to sink, with stubs for callees. No whole files.
3. **Pseudonymise.** Identifiers are renamed consistently (`fn_3`, `param_1`), strings and comments are neutralised, and listed business terms are removed. The mapping stays in the vault.
4. **Guard.** Immediately before sending, an **egress guard** scans the final bytes for any recorded secret, listed term or original identifier, and for residual personal data. A hit blocks the request. The guard sits in the only code path that opens a connection to a provider. What a provider of kind `cli-bridge`, a program on your machine, sends on its own is outside it.
5. **Ledger.** Every request, sent or blocked, is appended to a hash-chained **egress ledger** with the payload hash. The ledger is the evidence of what left.
6. **Restore.** The model's verdict, written about `fn_3` and `param_1`, is mapped back to real files, lines and names locally, and only then rated and reported.

The **privacy level** chooses how far to go:

| Level | Disclosed |
|-------|-----------|
| L0 | nothing |
| L1 | code with secrets and personal data replaced |
| L2 | L1 plus pseudonymised identifiers |
| L3 | L2, minimal slice only (default) |
| L4 | abstract data-flow facts, no code |

A **policy** (organisation and project) sets floors and per-path, per-rule and per-provider levels; `never-send` overrides everything. The strictest applicable rule wins.

## 4. What is measured

The project measures rather than asserts. The evaluation harness (see the [Evaluation guide](evaluation.md)) reports:

- **Detection quality** at each level and for each provider: precision, recall and F1 with bootstrap confidence intervals, against labelled datasets.
- **Canary exposure**: planted secrets, personal data, business terms and injected unique identifiers searched for in every payload. None may be found at any level, names from L2 up. The run is *blind* unless it says otherwise: the tool is not told which terms are planted.
- **Identifier recovery**, **sector inference** and **slice stitching**: how much of the real code base an observer could rebuild from the payloads.
- **A privacy score per scan**, with each component labelled as measured, indicative or not computed.

Three results of 25 December 2026, all offline with the mock provider. The commands, the full files and what changed since earlier versions of this page are in [`docs/research/results/`](../research/results/README.md).

**What got out of the planted values.** Arm: **blind**: the tool was told of no business term, as with a client who has listed none. KavachBank with values that were made up when the run started; each cell is what got out, of the values in the code the payloads were made from, with the 95 percent interval.

| Level | Canary gate | Secrets | Personal data | Business terms |
|-------|-------------|---------|---------------|----------------|
| L1 | **fail** | 0 of 20 (at most 16.8%) | 0 of 11 (at most 28.5%) | 10 of 18 (55.6%, 30.8% to 78.5%) |
| L2 | pass | 0 of 20 (at most 16.8%) | 0 of 11 (at most 28.5%) | 0 of 18 (at most 18.5%) |
| L3 | pass | 0 of 19 (at most 17.6%) | 0 of 11 (at most 28.5%) | 0 of 15 (at most 21.8%) |
| L4 | pass | 0 of 14 (at most 23.2%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) |

L1 fails. It removes secrets, personal data and *listed* terms and keeps comments, texts and names, so business terms that nobody had listed go out: more than half of those in the code that was sent. A word that stands in many places of the code is recognised as a business word without a list; of the eleven terms made up for this run, the ten that stand in one place went out, and the eleventh, a variable that is used again, did not. Earlier versions of this page said that L1 passes; that run had given the tool the list of planted terms. With the list supplied, L1 passes again, which says only that a listed term is found. **Do not use L1 with a remote provider for code whose vocabulary is confidential unless the term list is complete.** From L2 up comments and names are replaced, and no planted value got out. The samples are small: none of 12 does not rule out a rate of 26 percent. At L1 a secret is removed when its form, its name or the words beside it give it away; a password that nothing names, such as the third argument of a call, is sent, and no such value is among those planted.

**What an attacker reads from the payloads.** Arm: **blind**, from L2 up, since no attack is run on a level that leaks.

| Level | Identifier recovery | Code coverage | Pairs linkable | Payloads that point to the project |
|-------|--------------------:|--------------:|---------------:|---------------------------:|
| L2 | 0.24 | 0.49 | 0.18 | 1.00 |
| L3 | 0.33 | 0.14 | 0.15 | 0.85 |
| L4 | not measured | 0.00 | 0.00 | not measured |

L3 sends about half of the lines that L2 sends (291 against 554, of 955). It is not lower than L2 in every column: 14 of the 42 project names in the code it sends can still be read, whole or in part, against 21 of 88 at L2, because the names of public libraries stay in clear and some project names share their words (`fetchPartnerRate` and `fetch`). The last column is the share of payloads that single out this project among 59 public ones for a reader who already has its code: **hiding names does not hide a project whose source is known**, because its structure is still there. L4 sends abstract facts instead of code.

**Somebody else's code.** Arm: **blind**. The 300 code samples of workload 4 of the LLM-Redactor benchmark, in which its authors marked every private name ([RESOURCE.md](../../RESOURCE.md)), run through detection, redaction, pseudonymisation and the guard. A cell counts marks in the samples that were not blocked.

| Level | Leaked exactly | Leaked in part | Either | Samples blocked |
|-------|----------------|----------------|--------|-----------------|
| L1 | 665 of 794 (83.8%, 81.0% to 86.3%) | 7 of 794 (0.9%, 0.4% to 1.8%) | 672 of 794 (84.6%, 81.9% to 87.1%) | 81 of 300 (27.0%, 22.1% to 32.4%) |
| L2 | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 81 of 300 (27.0%, 22.1% to 32.4%) |
| L3 | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 81 of 300 (27.0%, 22.1% to 32.4%) |

At L1 more than eight of ten marked names went out: L1 keeps names by design. The day before, 27 of the 55 API keys were among them, all in `ENV` lines of Dockerfiles; that was a fault of L1 and not its design. It was found in this benchmark and mended, so that none of the 55 goes out now no longer says how L1 does on keys it has not met. From L2 up none did, in the samples that gave a payload. **About a quarter of the samples gave none**: 81 are GraphQL schemas, logs and Markdown texts, which CodeKavach does not prepare for a model. A blocked sample leaks nothing and is not reviewed either, so it is counted apart and its names are in no rate: the zero at L2 stands for 794 of the 1,118 marked names.

These figures come from one small synthetic project, one synthetic benchmark and attackers without a language model. They show where the protection holds and where it does not on this material; they do not show that the figures generalise. An attack by a language model is built (`--attacker-provider`) and no run with one is published yet, so nothing here says how many names a good model would guess.

## 5. Known limits

Stated plainly, because the value of this document depends on it.

- **Structure is still disclosed.** A slice is real program structure. At L2 and L3 the control flow, the shape of literals (the skeleton of an SQL string, the number of arguments to a call) and the names of public library APIs are visible. Library names reveal the technology stack and hint at the domain. One word is enough for a guess: until short strings were replaced too, a keyword classifier named the right sector of the sample at L2 from a single dictionary key, `"fee"`. In the current results it finds no evidence from L2 up, and still names the sector at L1. A language model may do better; none has been run for a published result.
- **The zero-leak check is verbatim.** It proves that no recorded secret, listed term or original identifier appears literally in anything sent. It does not detect a paraphrase, an encoding, a translation or an acronym of a term, and it cannot check a term nobody listed. The quality of the term list is part of the control; `codekavach privacy terms` helps build it.
- **Meaning is not measured exhaustively.** What an adversarial provider could reconstruct (business-logic summarisation, re-assembly of slices across many requests, re-identification of the project from its API usage) is an open research question. The harness measures a defined set of heuristic attackers. A low score means these attackers recovered little, not that no attacker could.
- **Cross-request linkage.** With consistent pseudonyms, payloads in one scan can be linked to each other (the L2 and L3 linkability above). Per-request pseudonyms remove the link at the cost of cache hits and cross-slice reasoning. Over many scans, the union of what a provider has seen grows; an exposure budget can cap it, and is off by default.
- **Utility has a cost.** Stricter levels give the model less to work with. The privacy-utility frontier is reported per dataset; on real models it must be measured, not assumed. The committed results use the mock provider, whose verdicts carry no judgement.
- **Model quality.** A model can miss a vulnerability or invent one. The report keeps the deterministic evidence next to the model's verdict, and a human triages.
- **Not covered.** Side channels (timing, request size), compromise of the client machine or the vault passphrase, a user who pastes code by hand, and provider-side logging of metadata that is not payload.
- **Paths that must never be disclosed in any form** should be assigned L4 or L0, or `never-send`, by policy, and reviewed with a local model.

## 6. Using it responsibly

Start with **No-send (dry run)** on, read the payloads in Privacy Inspect, and run the zero-leak and ledger verification before the first real scan. Set an organisation minimum level. Put your own domain terms in the term list. Treat the privacy score as a summary of measured components, not a certificate. When the stakes are high, use a local model.

## 7. Related work and references

The design builds on the OWASP Code Review Guide and ASVS, MITRE CWE and CAPEC, CVSS 4.0, SARIF, and the research collected in [`RESOURCE.md`](../../RESOURCE.md) and [`REFERENCE.md`](../../REFERENCE.md). The privacy layer's levels, policy and score are specified in [Privacy levels, policy and score](../privacy/policy-levels-score.md); the architecture and invariants in [`ARCHITECTURE.md`](../ARCHITECTURE.md).
