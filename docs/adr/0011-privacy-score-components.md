# ADR-0011: Privacy score components

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-19 |
| Deciders | CodeKavach maintainers |
| Issue | #258 (E28-03) |
| Affects | `codekavach.privacy.attest`, `codekavach.privacy.attestation`, `codekavach privacy score`, the report's privacy attestation, `tools/dev/release_gate.py` |

## Context and problem statement

An auditor and a client both ask "how private was this scan?". Any single number answers a different question for each reader and hides which part was measured and which was assumed. The scan can measure some things exactly (what share of the repository left, whether a configured term appears in a recorded payload, whether placeholders link payloads) and can only indicate others (how much context a pseudonym carries). Attacker metrics, such as identifier recovery, need models and a harness and cannot be computed per scan.

## Decision drivers

- The reader must see which figures are measurements and which are indicators.
- Nothing the score reports may contain client material: only counts and ratios leave it.
- A figure that was not computed must say so and name who computes it, never show a blank.
- A residual domain term in a payload is a defect and must stop a release.

## Considered options

1. One headline score only.
2. Components only, with no summary.
3. Named components, each labelled `measured`, `indicative` or `not_computed`, plus a documented summary formula that is shown next to them.

## Decision outcome

Option 3. Every component carries a name, a value in points (or `None` for a count or a component that was not computed), the raw figure, a unit, a kind and a basis line.

| Component | Kind | What it is | What it is not |
|-----------|------|------------|----------------|
| `level_strength` | indicative | the weakest level any payload was prepared at | a proof that the level held |
| `disclosure_volume` | measured | union share of repository lines disclosed | a measure of how sensitive those lines were |
| `residual_terms` | measured | configured domain terms found verbatim in ledger payloads | a search for terms nobody configured |
| `linkability` | measured | placeholder tokens shared by more than one payload | a test of cross-scan linkage |
| `budget_usage` | measured | disclosed share against the aggregation ceiling | meaningful without a ceiling (then `not_computed`) |
| `ledger_integrity` | measured, or `not_computed` without ledger entries | the hash chain verifies | evidence about what the provider kept |
| `placeholders_applied` | measured | placeholders by subtype across the scan | a count of what detection missed |
| `public_surface` | indicative | names sent in clear and their share of payload tokens | harmless: a set of libraries can fingerprint a stack |
| `naming_channel_index` | indicative | mean distinct clear names beside each pseudonym, over 20, clamped to 0..1 | an identifier-recovery rate |
| `identifier_recovery` and five more | not_computed | attacker metrics, named with the harness that owns them | computed here |

The summary is `round(0.35 level + 0.30 disclosure + 0.25 residual + 0.10 linkability)`, capped at 40 when a residual term is found, 50 when the ledger chain is broken and 60 when the aggregation budget is exceeded. The formula is printed with the score. The newer components do not enter it, so adding them changed no recorded score.

### Consequences (positive, negative, neutral)

- Positive: a reader sees the whole metric list, including what was not measured.
- Negative: the summary can still be quoted alone; the renderers always print the components with it.
- Neutral: components marked indicative may change definition between versions; the basis line names the definition.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/unit/privacy/test_attest.py` checks each component's kind and arithmetic, the bound of `naming_channel_index` (hypothesis) and that `surface_of` returns no placeholder. `tests/unit/tools/test_release_gate.py` checks that a missing, unchecked or non-zero `residual_terms` stops the tag.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The score reads recorded payloads locally and returns counts and ratios only; no original value from the vault and no name leaves `compute_privacy_score` or the attestation. The release gate strengthens the release process by refusing a release whose score found a residual term.

## Implementation notes (optional; the only section that may grow after acceptance)

A score is emitted even when a component is `not_computed`; the component says why instead of the whole score being withheld. The issue asked for the opposite (no score at all); the attestation's components already show which parts are missing, and withholding the score would hide the measured parts too.

Amended 2026-12-24 (#290): the summary, and only the summary, is withheld (`null`) when the ledger has no entry to verify. Before that, a scan whose ledger had been deleted was attested as "verified" with 100 out of 100, because an empty chain has no broken link. A cap was considered instead and rejected: a scan that legitimately sent nothing would then rank below one that sent code, which says something false, while "no score, there is no ledger to check" is true of both. The components are still listed. A ledger with fewer entries than the scan's own records count is `broken`, with the existing cap of 50.

## Links

- `docs/privacy/policy-levels-score.md`
- `src/codekavach/privacy/attest.py`
