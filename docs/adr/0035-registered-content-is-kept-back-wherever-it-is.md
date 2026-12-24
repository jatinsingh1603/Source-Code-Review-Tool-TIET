# ADR-0035: Registered content is kept back wherever it is found

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | privacy maintainers |
| Issue | #253 |
| Affects | `codekavach.privacy.protect` (new), `codekavach.privacy.policy`, `codekavach.privacy.stages`, `codekavach.privacy.egress`, `codekavach.cli.protect`, `codekavach.server.protected`; `docs/ARCHITECTURE.md` sections 3 and 6; I4 strengthened |

## Context and problem statement

`never_send` names paths. A pricing or fraud module that is copied to another folder has another path, and its slices may leave. A customer number has no shape that a detector could know, so it leaves too wherever comments and literals are sent. How can an operator say "this content, wherever it is"?

## Decision drivers

- A rename, a formatter or other comments must not defeat the protection.
- What is stored to recognise the content must not disclose it.
- When the tool cannot tell whether something is protected, nothing leaves (I4).
- The protection can only make treatment stricter, and must not block a project's ordinary code.

## Considered options

1. Compare the text of payloads with the registered text in the egress guard. Rejected for code: the guard sees pseudonyms, and the text itself would have to be stored.
2. Hash whole functions. Rejected: one changed line defeats it.
3. Keyed fingerprints of token sequences for code, compared before anything is cut, and keyed hashes for values, compared in the guard. Chosen.

## Decision outcome

**Code.** The tokens of a function are its leaves in the syntax tree. Names become `I` and literals `V`; comments, docstrings, imports, commas, semicolons and redundant brackets are left out. Every run of 20 tokens is hashed with a key, and of every 8 neighbouring hashes the smallest is kept (winnowing), so any 27 tokens in common share a fingerprint. A function counts as a copy when it shares 60 % of the fingerprints of the registered one, or when 60 % of its own are from it, so an excerpt and a copy inside a longer function are found. Functions under 60 tokens, code outside functions under 150 and anything with fewer than 8 fingerprints are too ordinary to be recognised and are not compared.

These numbers were set by comparing the functions of this repository with each other (842 files, about 5,000 functions, 12.7 million pairs from different files). About 120 pairs are over the threshold, and those looked at are functions that do the same thing step by step. A shorter run or a lower minimum let import blocks and tables match.

**Where it applies.** The match is one more axis of the policy engine, `protected_content`. A file with a copy is never sent, or held to L4. Because every reader of code asks that engine, slices, stubs, context rounds, discovery and route tables follow without rules of their own. A file that has no usable syntax tree while code is registered counts as protected. That includes the configuration files and SQL that are sent without a tree ([ADR-0036](0036-configuration-files-are-sent-word-by-word.md)): a manifest can hold a script and SQL a function.

**Values.** A value is reduced to its letters and digits in lower case and hashed with a key. The guard has an eighth scanner that finds a registered value in the finished request, written as registered or, at the edges of words, with other separators. Values under six letters and digits are refused, because they are easy to guess and match unrelated text.

**The store.** `protected.json` has mode 0600 and is written in one step. It holds hashes, token counts, the action, the label, and a message authentication code over all of it. Keys are derived from the scan salt in the vault, one for each purpose. The store is outside what a project's configuration can switch off: when `project.state_dir` points elsewhere and a store was left where it was before, nothing is sent.

**On the server** each scan has a state directory and vault of its own, so the same authenticated document is a column of the project, in the database that every worker reads. Its key comes from the organisation's data key and the project id. A run gets it as a file in its workspace with that key, not with the vault's. The new permission `privacy:protect` belongs to auditors and administrators: a developer may see what is registered but not end it.

**Third-party code.** Fingerprints that occur in the project's third-party files are left out when code is registered. They are not subtracted at scan time, because a copy placed in such a folder would then switch the protection off.

### Consequences (positive, negative, neutral)

- Positive: a copied or renamed module is withheld without anybody updating a path list.
- Negative: all code files are compared when code is registered. This took about 30 seconds for the 842 files of this repository, parsing included.
- Negative: a function of the same steps is withheld although nobody copied it. It is still reported by the rules.
- Neutral: deleting the store ends the protection. Whoever can delete it can also change the policy.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/privacy/test_protected_content.py` runs real scans over renamed, reformatted, edited and embedded copies, compares the bundled projects with each other, damages the store in six ways, and checks with Hypothesis that a registration never makes treatment less strict. The defect `scanner_removed:protected_value` in `tests/support/mutate.py` proves that the tests notice when the scanner is gone.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I4 is strengthened: a store that cannot be trusted stops egress. I2 is strengthened by one more scanner. The others are unchanged. Labels are kept in the local decision artefact only; they never enter a payload, the ledger, a log or an integration. The provider is not told that a block happened.

## Links

- [ADR-0010](0010-privacy-level-semantics.md): what each privacy level sends
- [ADR-0026](0026-business-words-are-mined-and-hidden.md): business words that are hidden inside code that is sent
