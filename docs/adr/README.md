# Architecture decision records

An architecture decision record (ADR) captures one significant decision: the problem, the options considered, the choice and its consequences. With many contributors and coding agents working without shared conversation history, ADRs are the durable memory of why the system is the way it is. `docs/ARCHITECTURE.md` is normative and changes only through an ADR.

## When an ADR is required

Write an ADR when a change:

- alters `docs/ARCHITECTURE.md`;
- adds, removes or renames a package;
- touches a privacy invariant (I1 to I6) or an import contract;
- adds an outbound network destination;
- adds a runtime dependency with a licence other than MIT, BSD, Apache-2.0, ISC or PSF;
- reverses an earlier ADR.

An ADR is not required for ordinary implementation choices inside a package.

## Lifecycle and status values

| Status | Meaning |
|--------|---------|
| Reserved | Number held for an issue that will write the record; no file yet |
| Proposed | File exists and is under discussion |
| Accepted | Decision in force; the decision text is now immutable |
| Superseded by ADR-XXXX | Replaced by a later record |
| Rejected | Considered and not adopted; kept for the record |

Once a record is `Accepted`, only two things may change: its status line, and the optional final section `Implementation notes`, which implementing issues may extend with facts (tables, file names, test names) that do not alter the decision. To change a decision, write a new ADR that supersedes the old one, update the status line of both records, and update this index.

Every record has a "Privacy impact" section stating whether invariants I1 to I6 are strengthened, unchanged or weakened, and why. It may not be left empty.

## Numbering and creating a record

Files are named `NNNN-kebab-case-title.md`: four digits, zero padded, then a slug of the title (lower-case ASCII letters and digits joined by single hyphens, at most 60 characters). Numbers are never reused. Create a record with the helper, which picks the next free number (skipping reserved ones), copies `0000-template.md`, fills in number, title and date, and adds a row below:

```bash
uv run python tools/dev/new_adr.py "Title of decision"
```

If the title matches a `Reserved` row, the helper uses that number and changes the row to `Proposed`. `uv run python tools/dev/new_adr.py --check` verifies that this index and the record files agree.

## Index

| Number | Title | Status | Date | Supersedes | Issue |
|--------|-------|--------|------|------------|-------|
| [0001](0001-technology-stack.md) | Technology stack | Accepted | 2026-10-05 | | #21 (E01-10) |
| [0002](0002-external-engines-as-subprocesses.md) | External engines as subprocesses | Accepted | 2026-10-05 | | #22 (E01-11) |
| [0003](0003-single-egress.md) | Single egress | Accepted | 2026-09-27 | | #23 (E01-12) |
| [0004](0004-changelog-and-versioning.md) | Changelog and versioning | Accepted | 2026-10-05 | | #33 (E01-22) |
| [0005](0005-logging-and-no-telemetry.md) | Logging and no-telemetry | Accepted | 2026-09-27 | | #24 (E01-13) |
| [0006](0006-configuration-layering-secrets-and-trust.md) | Configuration layering, secrets and trust | Accepted | 2026-09-28 | | #81 (E03-01) |
| [0007](0007-pipeline-contracts.md) | Pipeline contracts | Proposed | 2026-09-28 | | #126 (E04-01) |
| [0008](0008-cli-conventions.md) | CLI conventions | Proposed | 2026-10-04 | | #160 (E05-01) |
| [0009](0009-domain-model-conventions.md) | Domain-model conventions | Proposed | 2026-10-06 | | #49 (E02-01) |
| [0010](0010-privacy-level-semantics.md) | Privacy level semantics | Proposed | 2026-11-13 | | #250 (E25-02) |
| [0011](0011-privacy-score-components.md) | Privacy score components | Proposed | 2026-12-19 | | #258 (E28-03) |
| [0012](0012-provider-endpoints-and-plain-http.md) | Provider endpoints and plain HTTP | Proposed | 2026-12-23 | | #241 (E22-01) |
| [0013](0013-prices-are-not-shipped.md) | Prices are not shipped | Accepted | 2026-12-23 | | #243 (E22-03) |
| [0014](0014-server-roles-are-held-per-organisation.md) | Server roles are held per organisation | Proposed | 2026-12-23 | | #273 (E33-03) |
| [0015](0015-public-security-values-in-payloads.md) | Public security values in payloads | Proposed | 2026-12-23 | | #253 (E26-02) |
| [0016](0016-files-that-ship-beside-the-code.md) | Files that ship beside the code | Accepted | 2026-12-24 | | #287 (E39-01) |
| [0017](0017-provider-terms-are-data.md) | Provider terms are data, and an intermediary is a processor | Proposed | 2026-12-24 | | #241 (E22-01) |
| [0018](0018-vault-key-custody-per-organisation.md) | An organisation can hold the key of its own vaults | Proposed | 2026-12-24 | | #273 (E33-03) |
| [0019](0019-command-line-providers-are-off-by-default.md) | Command line providers are off by default | Proposed | 2026-12-24 | | |
| [0020](0020-fingerprints-start-at-the-project-root.md) | The path in a fingerprint starts at the project root | Proposed | 2026-12-24 | | #240 |
| [0021](0021-discovery-is-asked-for-and-kept-apart.md) | Discovery is asked for, budgeted and kept apart from the findings | Proposed | 2026-12-24 | | |
| [0022](0022-reports-render-away-from-the-request.md) | Reports render away from the request | Proposed | 2026-12-24 | | |
| [0023](0023-typed-languages-share-one-lowering.md) | Languages with declared types share one lowering | Proposed | 2026-12-24 | | #235 |
| [0024](0024-answers-are-checked-against-the-code.md) | The answer of the model is checked against the code before the rating | Proposed | 2026-12-24 | | |
| [0025](0025-a-diff-scan-never-stands-for-the-project.md) | A diff scan never stands for the project | Proposed | 2026-12-24 | | #272 |
| [0026](0026-business-words-are-mined-and-hidden.md) | Business words are mined from the code and hidden without being listed | Proposed | 2026-12-24 | | #253 |
| [0027](0027-imported-sarif-belongs-to-the-project.md) | An imported SARIF log belongs to the project | Proposed | 2026-12-24 | | #272 |
| [0028](0028-access-control-is-analysed-on-its-own.md) | Who may call a route is decided from the guards of the whole project | Proposed | 2026-12-24 | | #235 |
| [0029](0029-a-change-cannot-silence-its-own-findings.md) | A change cannot silence its own findings | Proposed | 2026-12-24 | | #240 |
| [0030](0030-a-change-is-judged-by-its-base.md) | A change is judged by its base | Proposed | 2026-12-24 | | #240, #276 |
| [0031](0031-providers-added-on-the-dashboard.md) | A provider added on the dashboard stays inside the machine's allow-list | Proposed | 2026-12-24 | | #273 |
| [0032](0032-findings-about-something-missing-show-the-whole-function.md) | Findings about something missing show the whole function | Proposed | 2026-12-24 | | #247 |
| [0033](0033-release-contents-versions-and-distribution.md) | Release contents, versions and distribution | Accepted | 2026-12-24 | | #287 (E39-01) |
| [0034](0034-an-answer-to-a-coding-assistant-is-a-disclosure.md) | An answer to a coding assistant is a disclosure | Proposed | 2026-12-24 | | #290 |
| [0035](0035-registered-content-is-kept-back-wherever-it-is.md) | Registered content is kept back wherever it is found | Proposed | 2026-12-24 | | #253 |
| [0036](0036-configuration-files-are-sent-word-by-word.md) | Configuration files and SQL are sent word by word | Proposed | 2026-12-24 | | #253 (E26-02) |
| [0037](0037-provider-adapters-of-other-distributions-are-named-not.md) | Provider adapters of other distributions are named, not guessed | Proposed | 2026-12-24 | | #241 |
| [0038](0038-a-local-model-reviews-what-may-not-leave.md) | A local model reviews what may not leave | Proposed | 2026-12-24 | | #241 |
| [0039](0039-vendor-batches-counters-and-the-litellm-library-are-not-used.md) | Vendor batches, vendor token counters and the LiteLLM library are not used | Proposed | 2026-12-24 | | #243 |
| [0041](0041-the-action-runs-on-the-runner.md) | The GitHub Action runs on the runner and not in a container | Proposed | 2026-12-24 | | #276 |
| [0042](0042-restricted-projects.md) | A project can be restricted to its members | Accepted | 2026-12-24 | | #290 |
| [0043](0043-one-server-serves-one-installation-of-its-own-app.md) | One server serves one installation of its own GitHub App | Proposed | 2026-12-24 | | #276 |
| [0044](0044-a-change-is-checked-before-the-commit.md) | A change is checked before the commit | Proposed | 2026-12-24 | | #290 |
| [0045](0045-a-change-of-the-vault-key-is-journalled.md) | A change of the vault key is journalled | Proposed | 2026-12-24 | | #213 (E10-03) |
| [0046](0046-several-models-judge-the-same-finding.md) | Several models judge the same finding | Proposed | 2026-12-24 | | #247 |
| [0047](0047-gate-rules-and-team-decisions.md) | Gate rules and team decisions | Proposed | 2026-12-24 | | #240 |
| [0048](0048-optional-report-libraries-and-pdf-signatures.md) | The optional report libraries and how a PDF is signed | Proposed | 2026-12-24 | | #292 |

### Amendment records

An amendment record extends a decision under the exception procedure of that decision. It carries no number of its own and is not an index row.

| Record | Amends | Issue |
|--------|--------|-------|
| [ADR-0003 exception: key management](ADR-0003-exception-kms.md) | [0003](0003-single-egress.md) | #213 (E10-03) |
| [ADR-0003 exception: Google sign-in](ADR-0003-exception-google-sso.md) | [0003](0003-single-egress.md) | #337 |
| [ADR-0003 exception: OpenID Connect sign-in](ADR-0003-exception-oidc-sso.md) | [0003](0003-single-egress.md) | #269 |
| [ADR-0003 exception: cloud sign-in](ADR-0003-exception-cloud-sign-in.md) | [0003](0003-single-egress.md) | #241 (E22-02) |
| [ADR-0003 exception: evaluation dataset fetch](ADR-0003-exception-dataset-fetch.md) | [0003](0003-single-egress.md) | #278 (E36-01) |
