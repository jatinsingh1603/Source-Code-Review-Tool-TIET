# ADR-0032: Findings about something missing show the whole function

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | review pipeline maintainers |
| Issue | #247 |
| Affects | `codekavach.core.absence` (new), `codekavach.privacy.slicing`, `codekavach.analysis.authz`, `codekavach.analysis.verify`; `docs/ARCHITECTURE.md` sections 6 and 7.4; invariants unchanged |

## Context and problem statement

Most findings point at a line that does something wrong. The slicer sends that line with the statements it depends on, and that is enough to judge it. A route without a check of the caller has no wrong line. In a scan with a real model the slice of such a route kept the statement that opens the database connection and left out the one that closes the account. The model answered that nothing was at risk, the second look agreed, and a real flaw was dismissed. The same holds for every flaw that is the lack of something: a missing encryption, a missing validation, a missing limit. What does a model have to see before its "not vulnerable" counts?

## Decision drivers

- A model must not dismiss a finding because of what was cut away without a word.
- No more code leaves than the question needs, and nothing that the policy withholds.
- The same input gives the same slice.

## Considered options

1. Keep the slice and tell the model in the prompt that something may be missing. Rejected: it cannot know what, and a cautious answer to every question is no help either.
2. Send the whole file for these findings. Rejected: at L3 that discloses functions the finding is not about.
3. Send the whole function, describe what it calls, show how routes beside it are guarded, and accept a dismissal only from an answerer who saw every step. Chosen.

## Decision outcome

**Which findings.** `rests_on_absence` in `core/absence.py` decides by the CWE number, from one list: authorisation and authentication, origin, certificate and signature checks, unprotected data and channels, missing input limits, and results that nobody checks. A finding with a taint path is never one of them, because the path shows what is wrong.

**What is sent.** The backward slice is skipped for them; the enclosing function comes first.

- A finding of the access-control analysis names the function that answers the route. When it stands in another place or file than the registration, it is part of the slice.
- It also names up to three guarded routes of the same file. Their decorators, registration and signature are shown, never their bodies.
- A callee of the project keeps its stub. The stub says `reads_stored_data` or `changes_stored_data` when the body holds a statement for a database or a published name of a database client that does so. A module that is imported by its bare name and lies beside the file is found, too.
- Over budget, the import lines go first, then the guarded routes, then lines of the function.

**When a dismissal counts.** `verify` compares the function with the lines that were disclosed. When a line with a call or with a use of a parameter was not among them, the dismissal is set aside with the reason `operation_not_shown` and the place of the first such line, and the finding asks for a person. A confirmation is not affected.

### Consequences (positive, negative, neutral)

- Positive: a missing check is judged with the operation it should protect in view.
- Negative: these findings send more lines than a backward slice does, at most the function, its handler and three signatures, within the same token budget.
- Negative: a correct dismissal of a function too long for the budget is set aside. A person decides then.
- Neutral: only what stands in the named functions is compared. A step inside a callee is described by its stub and does not count as hidden.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/unit/privacy/slicing/test_absence.py` cuts slices from the candidates that the analysis really makes, and fails when the operation, the handler or the guarded signatures are missing, when a body of a compared route is sent, or when a withheld file is used. `tests/unit/analysis/verify/test_evidence.py` holds the rule for dismissals.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The added lines are segments and stubs of the same slice: they pass the detectors, the pseudonymiser and the guard like all others, and a file that is never sent, vendored or generated adds nothing. The two new words of a stub are fixed vocabulary and hold no name of the client. The slice is a function of the code, the finding and the budget only (I5).

## Links

- [ADR-0010](0010-privacy-level-semantics.md): what each privacy level sends
- [ADR-0024](0024-answers-are-checked-against-the-code.md): the check of an answer
- [ADR-0028](0028-access-control-is-analysed-on-its-own.md): the access-control analysis
