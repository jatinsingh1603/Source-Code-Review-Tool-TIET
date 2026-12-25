# Auditor guide

This guide is for the person who reads a CodeKavach report, decides what to believe in it, and signs off. It explains the structure of the report, how to judge a single finding, and how to use the privacy attestation and the egress ledger as evidence of what was disclosed to the model provider.

## 1. What the report contains

The PDF and HTML reports are generated from one document model, so every format says the same thing.

| Section | What to look for |
|---------|------------------|
| **Executive summary** | Counts by severity, the three to five findings that matter most, and one paragraph in plain language. Written for a reader who will not open the findings. |
| **Scope and methodology** | What was scanned (files, languages), when, with which engines, privacy level, provider and model. Anything not scanned (skipped files, unsupported languages) is listed here. |
| **Risk matrix** | Findings placed by likelihood and impact. |
| **Findings** | One entry per finding, see section 2. |
| **Compliance annex** | One table per framework selected in `reporting.annex.frameworks` (else `reporting.compliance`): each clause, its title, what the review contributed, the findings that are evidence against it and a status of evidence provided, no findings or not assessed. See section 1.1. |
| **Access-control map** | Every web route the analysis found, what stands in front of it and whether the record it names is compared with the caller. See section 1.3. |
| **Privacy attestation** | What was prepared, what left the machine, and the checks that were run on it, see section 4. |
| **Appendix** | Tool and rule versions, ledger head hash, integrity manifest (SHA-256 of every report file). |

The retest (delta) report compares two scans by finding fingerprint and lists each finding as new, fixed, still present, regressed (fixed before, present again) or not reassessed. A finding that is gone counts as fixed only when the current scan analysed the file that held it: a file the current scan excluded, skipped, could not parse or did not analyse puts the finding under **Not reassessed**, with the reason. Severity and status changes are listed beside, and a severity change after a change of rating settings is marked as such rather than as a code change. Write it with `codekavach report --format delta --baseline <earlier scan id>`, or set `reporting.delta.previous_scan`.

### 1.1 The compliance annex

How a finding reaches a clause, where each table comes from and what still awaits review: [compliance mapping](../compliance-mapping.md).

The annex presents evidence against a clause; it does not state that the client complies, and its wording (the disclaimer, the status labels, the sentence about each row) is fixed in the document model, so every format says the same. **No findings** means that no finding of this review maps to the clause in the analysed code. It does not mean the control was tested or is met. **Not assessed** means CodeKavach has no complete clause table for the framework (OWASP ASVS and CAPEC are shown only by the clauses findings name), or the scan analysed no file. Every framework names its mapping table and version. The India overlays (RBI, the RBI IT governance direction, SEBI CSCRF and CERT-In) are still in draft review, so their rows show the section title without a clause number and must not be cited as a reviewed mapping. The compliance mapping printed with each finding, in every format and in the dashboard, follows the same two rules: it lists only the frameworks selected in `reporting.compliance`, and a draft mapping by its title with "(draft mapping)". A framework that was not selected is not shown.

The annex is part of the HTML, PDF and Word reports, and `codekavach report --format annex` writes it on its own as `report.annex.html` (the renderer writes a PDF or Word file when the target ends in `.pdf` or `.docx`). Both names, `annex` and `delta`, can also stand in `reporting.formats`. A scan then writes the delta against the scan that `reporting.delta.previous_scan` names, and reports the format as failed (`missing_baseline`) when none is named or it is no longer stored. `reporting.annex.standalone = true` adds the annex to every run.

### 1.2 The Word report

In the Word report each line of an evidence snippet is a table row that Word will not split across a page, and a snippet of up to 40 lines is kept on one page. Code is set in Consolas on every run, with spelling and grammar checking off, so Word neither swaps the font nor marks the code. Text from the scanned code or the model never becomes a Word field: field braces and a leading `=` stay plain text, and a bidirectional control character is printed as its code point, such as `[U+202E]`, so it cannot reorder what you read. `reporting.docx.include_toc_field = false` leaves out the contents field.

`reporting.docx.template` names a client Word template, filled through the package docxtpl (LGPL-2.1-only) in a sandboxed template environment that escapes every value. The template sees `report` (id, title, project, classification, prepared_for, prepared_by, version, issue_date, posture), `findings` (id, severity, title, cwe, owasp, location, status, description, impact, fix_now, prevent) and `annex` (the annex rows). A relative path is looked for in the project. Install the extra with `pip install 'codekavach[report-docx-template]'`; it is part of `codekavach[all]` and of the server images. Without it the Word format fails with `missing_optional_extra`, unless `reporting.docx.template_fallback = true` asks for the built-in document instead. A template is a Word file with fields such as `{{ report.title }}` and, for a table row per finding, `{%tr for f in findings %}`, `{{ f.title }}` and `{%tr endfor %}`.

`reporting.integrity.sign_pdf = true` signs the PDF itself, so that a PDF reader shows who signed it and whether it changed. `certificate_ref` names the PKCS#12 file with the key and the certificate (`file:/path/signer.p12`, or an environment variable that holds the file in Base64) and `certificate_passphrase_ref` its passphrase. It needs the `report-signing` extra, also part of `codekavach[all]` and of the server images. The time in the signature is the clock of the machine that wrote it: CodeKavach asks no time-stamping service and fetches no revocation list, so the signature proves who signed and not when. A report you asked to have signed is never delivered unsigned; the PDF fails with `missing_certificate`, `invalid_certificate`, `missing_optional_extra` or `signing_failed`, and `codekavach doctor` tries the certificate beforehand (`report:signing`).

### 1.3 The access-control map

An appendix of the HTML, PDF and Word reports, a sheet of the Excel workbook and a card on the scan's page. It lists the routes of applications built with Flask, FastAPI, Django, Django REST framework, Express or NestJS, those that need attention first.

| Column | Meaning |
|--------|---------|
| **Who may call it: Guarded** | At least one thing that runs before the handler, or in it, can turn a caller away. The names below say what and where it is: a decorator, a dependency, a router, the application, a class or the handler itself. |
| **Guard not verified** | Something is named like an access check, but its code never refuses anybody, or its code is not in the project. Read it. |
| **Public** | A sign-in or health route, or one the operator listed in `analysis.authz.public_routes`. |
| **Declared open** | The code says that anybody may call it, for example with `AllowAny`, or a guard lets requests that only read pass. Confirm that this is meant. |
| **No guard found** | Nothing in the code checks who is calling. A gateway in front of the service is not visible in the code. |
| **Record it names** | Whether the record that an identifier in the request selects is compared with the caller, or the route is limited to a role. |

Compare the map with what the application is meant to allow: a route that is guarded can still be open to the wrong people. The map holds route texts and names of the code, so it is not in the formats that are made to be passed on (SARIF, JSON, CSV, Markdown), no integration receives it, and no model is shown it. When the operator switched on the `authz` task, the model was asked about the unclear routes in a table of stand-ins (`route_1`, `handler_1`, the method and the state of each guard). The attestation counts these tables, the ledger holds the text of each, and the answers stand among the issues suggested by the model.

## 2. Reading a finding

Each finding carries the same fields:

- **Title, severity and confidence.** Severity is derived from impact and likelihood (and CVSS where a vector applies); confidence says how sure the analysis is that the issue is real.
- **Identifiers.** CWE, OWASP category, ASVS requirement, CAPEC pattern where known; CVSS 4.0 and 3.1 vectors with their scores.
- **Location.** File and lines. The code is shown with line numbers, with secrets masked.
- **Evidence.** For taint findings, the path from the untrusted **source** through each step to the dangerous **sink**. Follow it step by step: a break in the path means a possible sanitiser or a false positive.
- **Model verdict.** Whether the model judged it vulnerable, its confidence, its reasoning, the impact and the suggested remediation, with the **provider and model** that produced it.
- **Evidence check.** What this machine could confirm of the model's answer. "Needs review: the model called this not vulnerable, but ..." means that the reason did not hold, for example because the sanitiser it names is on another path; the finding then keeps its rank. "Rationale not supported" marks a confirmation in the same way. The corrected code in the remediation carries one of these labels: *the same rule no longer fires on this example*, or *could not be checked* with the reason. When the same flaw is still in it, only the guidance is shown. A silent rule is not a proof that the correction is right.
- **Engine and rule.** Which deterministic engine or rule found the candidate. What only the model raised is not a finding: it stands in the section *Issues suggested by the model (unconfirmed)*, with a status that says whether the model stood by it when it was asked about it alone or, for a route, whether the access-control analysis found the same.
- **Status and history.** open, confirmed, false positive, accepted risk or fixed, with who changed it and when.

### How much to trust a finding

1. A deterministic detection (rule or taint path) **and** a model verdict of vulnerable is the strongest case.
2. A deterministic detection with a model verdict of *not vulnerable* is a disagreement. Read the reasoning, then read the code. The tool does not hide it.
3. A suggestion of the model without a detection is a lead, not a conclusion, also when it is marked as verified. Reproduce it.
4. Secrets findings show the kind and location, never the value.

The model's text is advice. The code, the path and the engine are the evidence.

## 3. Verifying what the report says about itself

- **Integrity manifest.** The report bundle includes `report.manifest.json` and `SHA256SUMS`. Verify with `sha256sum -c SHA256SUMS` in the report directory. This detects a file altered after generation. The manifest also names the scan, the repository commit, the CodeKavach version, the rule packs and engines, the privacy level, the model, the prompt template hashes, the ledger head hash and any format that was not written, with its reason. Hashes alone do not stop a sender who alters a report and rewrites both files; the signature in the manifest does.
- **Signature.** `codekavach verify FOLDER --public-key signer.pub` checks every listed file and the Ed25519 signature of the manifest. It needs no project and no network. Get the public key by another route than the report: an administrator downloads it from the server (**Reports, Public key**, or `GET /api/v1/report-signing-key`). Without `--public-key` the command says only that the document is unchanged since *somebody* signed it and prints the key id for you to compare. The same command checks a downloaded `attestation.json`. A report rendered on the command line is signed when `reporting.integrity.signing_key_ref` names a key; otherwise the command reports *not signed*. Files that lie in the folder and are not in the manifest are named.
- **Reproducibility.** The scan records the version, the settings fingerprint and the rule set. A retest with the same inputs on the same version produces the same candidates.
- **Triage trail.** Status changes are stored with user and time and are visible in a finding's history.

## 4. The privacy attestation

The attestation is the answer to "what did you tell the model about our code". It is built from the ledger of the scan, not from the configuration, so it states what happened rather than what was intended.

It reports:

- **Level, provider, model and trust tier.** Hosted providers need a stricter minimum level than local ones.
- **Payloads sent, blocked and withheld.** *Blocked* means the egress guard stopped a payload because it still contained a recorded secret, a listed business term, a known original identifier or other residual personal data. *Withheld* means policy said the code must not be prepared at all.
- **Placeholders by type.** How many secrets, email addresses, identity numbers and so on were replaced, by kind. Values are never recorded.
- **Pseudonyms and tokens sent.** How many identifiers were renamed, and the approximate size of what was sent.
- **Ledger chain.** Whether the hash chain verifies, the number of entries, the head hash and what the check rests on (section 5). A broken chain is a failure of the evidence, not just a warning. The entries are also compared with the scan's own records, so a ledger that was deleted or cut short reads as broken. *Not checked* means the ledger has no entry at all, as for a scan at L0 or without a model: there was nothing to verify, and no privacy score is given.
- **Zero-leak check.** The number of terms checked and the occurrences found verbatim in anything sent. The expected value is zero. The check covers recorded secrets, listed domain terms and original identifiers.
- **Policy.** The hash of the policy applied, and which rules decided the level of each candidate.
- **Privacy score.** A 0 to 100 summary with each component shown and labelled as *measured*, *indicative* or *not computed*. The score is capped at 40 if a residual term was found, at 50 if the chain is broken, and at 60 if an exposure budget was exceeded. Read the components, not the headline.

### What the attestation does not say

- It does **not** prove that no meaning can be inferred from what was sent. At L2 and L3 the shape of the code (control flow, literal skeletons, public library names) is visible. The whitepaper's [Known limits](whitepaper.md#5-known-limits) lists the rest.
- The zero-leak check is a verbatim search. A paraphrased or encoded term is not found by it.
- The ledger shows requests made through CodeKavach. It cannot show what a user copied by hand.

## 5. Inspecting the evidence yourself

In the dashboard, open **Privacy Centre, Egress ledger**. Each entry has a sequence number, time, provider, model, level, payload hash, entry hash and previous hash. Open an entry to see the original code and the exact text sent side by side, with changes marked as secret, personal data, identifier or literal. Opening that pair is restricted to admins and auditors and every access is written to the audit log.

On the command line:

```console
$ codekavach privacy inspect --scan latest          # original and sent, side by side
$ codekavach privacy ledger verify                # chain and payload hashes
$ codekavach privacy score --scan latest            # score with every component
```

The ledger is append-only and hash-chained: each entry includes the hash of the previous one, and the hash of the payload it records. Changing or removing an entry breaks every hash after it. **Verify** recomputes them.

What this shows and what it does not: the chain is tamper-evident, not tamper-proof. An edited, inserted, removed or reordered entry breaks the chain. The end of the chain is sealed with the ledger's own key, so entries cut off the end and a chain rewritten with fresh hashes are found too, and the tool does not append to such a ledger. **Verify** states which guarantee the ledger has:

| Statement | Meaning |
|-----------|---------|
| *checked with the ledger's key* | The whole chain is the one that was written with the key. |
| *checked with the ledger's key from entry N on* | Entries before N come from an earlier release. They were consistent with each other when the seal was added, and cannot have changed since. |
| *keyed check not run* | There is a seal, but its key was not available where the check ran. Entries were checked against each other and against the seal's unauthenticated values. |
| *no keyed check* | The ledger is not encrypted, or nothing was appended since it came from an earlier release. Whoever can write the directory could have rewritten it. |

Two cases remain: an older copy of the whole state directory put back in place, and a change by somebody who holds the ledger's key. The check against both is an entry hash kept elsewhere. The report appendix and the verification file print the head hash; keep a copy outside the server (the signed-off report is one) and compare it later with `codekavach privacy ledger verify --expect-head HASH`. The server also compares with the entry its database recorded when the scan finished.

## 6. Sign-off checklist

1. Scope and methodology match the engagement; unsupported languages and skipped paths are acknowledged.
2. The scan ran at the agreed privacy level, with the agreed provider and model.
3. The ledger chain verifies, with a guarantee you accept, and the zero-leak check reports zero occurrences.
4. Blocked payloads were reviewed: each is a candidate the model did not see.
5. Every critical and high finding is confirmed, rejected or accepted with a written reason.
6. Model-only findings were reproduced before being reported as confirmed.
7. `codekavach verify` with the signer's public key passes for the report folder and the attestation.
8. The whitepaper's known limits were read and the residual disclosure is acceptable to the client.
