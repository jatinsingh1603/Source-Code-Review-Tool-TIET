# ADR-0010: Privacy level semantics

| | |
|---|---|
| Status | Proposed |
| Date | 2026-11-13 |
| Deciders | maintainers |
| Issue | #250 (E25-02) |
| Affects | `docs/ARCHITECTURE.md` sections 1 and 6.1; `codekavach.privacy.levels`, `codekavach.privacy.slicing`, `codekavach.privacy.stages`; invariants I1, I4, I5 |

## Context and problem statement

`docs/ARCHITECTURE.md` section 6.1 names five privacy levels, L0 to L4, but M1 implemented only L3. Section 1 says a local model may sit inside the trusted boundary and that "policy may then permit lower privacy levels", which leaves open what each level sends, on which unit of code, and what L0 means when a local model is configured. These are architectural choices, so they are recorded here rather than in code comments.

## Decision drivers

- A level must state what leaves the machine in terms an auditor can check against the ledger.
- Weaker levels exist for providers inside the trust boundary; they must not become a silent default.
- Every refusal fails closed (invariant I4); nothing is truncated into a misleading unit.
- The same input gives the same payload at every level (invariant I5).

## Considered options

1. L1 and L2 on the M1 minimal slice, differing from L3 only in transformations.
2. L1 and L2 on the enclosing function.
3. L1 and L2 on every file the candidate touches, whole, with a budget fallback.

## Decision outcome

Option 3, as stated by `LEVEL_PLANS` in `src/codekavach/privacy/levels.py` and rendered in `docs/reference/privacy-levels.md`:

| Level | Unit | What is applied |
|---|---|---|
| L0 | none | Nothing crosses the client trust boundary. No payload is built. The LLM review stage is dropped unless the provider's resolved trust tier is `local`. |
| L1 | file | Typed placeholders for secrets, personal data and domain terms; names, comments and structure are kept. |
| L2 | file | L1 plus consistent pseudonymisation of identifiers; comments are removed. |
| L3 | slice | L2 on the minimal slice (the default). |
| L4 | none | Abstract facts only. Delivered by E27-02 (issue #255): a closed-vocabulary fact bundle and one question. Before that a candidate resolved to L4 failed closed with `level_unavailable`; it never was, and is not, downgraded to L3. |

A whole-file unit may use `UNIT_BUDGET_FACTOR` (4) times `privacy.slice.max_tokens`. A file over that budget, or with more lines than one payload may have (`llm.defence.max_payload_lines`; added in December 2026, before which such a file was prepared and then refused), is never truncated: the selector falls back to the enclosing function, then to the sink window, and the slice records `fallback_reason = "over_budget"`, so the report can count how many L1 and L2 units were whole files.

A weaker level is opt-in. `privacy.level` and `privacy.min_level` default to L3, the provider tier floors (`privacy.provider_tier_levels`) still apply, and a project policy can only tighten (ADR-0006, E25-01).

### Consequences (positive, negative, neutral)

- Positive: L1 and L2 give a model inside the trust boundary the whole context a reviewer would read, which is what the weaker levels are for.
- Negative: a whole file pseudonymised at L2 holds more identifiers than a slice, so the egress guard's vault scanner (invariant I6) blocks an L2 request more often when a renamer leaves a name unrenamed. That refusal is fail-closed and ledgered; it is a cost in recall, not in privacy.
- Neutral: L1 discloses comments and string literals, which are also a prompt-injection surface; the attestation records `comments_retained`.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `tests/unit/privacy/test_levels.py`: every level has a plan, L0 and L4 send no code, transformations grow with the level, L4 fails closed, L0 drops review for non-local tiers.
- `tests/unit/privacy/slicing/test_wholefile.py`: the whole file is one segment, files are taken once, the budget refusal is curable, a never-send file is refused at once, and the selector records the fallback reason.
- `tests/integration/test_privacy_pipeline.py::test_l1_and_l2_send_whole_files_and_l3_a_subset`: on the sample application, L1 payloads keep the file's own names, L2 payloads contain none of them, and L3 payloads are smaller.
- `tests/unit/privacy/test_levels.py::test_the_reference_table_is_generated_from_the_plans`: the reference table cannot drift from `LEVEL_PLANS`.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

- I1 unchanged: the unit changes what is prepared, not how it leaves; every request still goes through the single egress transport and its guard.
- I2 unchanged: the LLM layer still receives `SanitisedPayload` only.
- I3 unchanged: the vault holds the mappings of every level that pseudonymises.
- I4 strengthened: L4 fails closed instead of downgrading, and an over-budget unit falls back to a smaller unit rather than a truncated one.
- I5 unchanged: the whole-file strategy is a pure function of the inventory; a test asserts equal slices for equal inputs.
- I6 unchanged at L2 and L3, where the guard's vault scanner still blocks any original of four characters or more. At L1 originals are sent by definition; L1 is permitted only where the operator lowered `privacy.level` and `privacy.min_level` and the provider tier floor allows it.

## Implementation notes (optional; the only section that may grow after acceptance)

- The consent downgrade gate is in `codekavach.cli.consent` (`consent_downgrade_required`, exit 3 without a terminal, asked again on one; `tests/unit/cli/test_consent.py`). L0 with a remote provider is refused when the configuration is validated, as `CK-CFG-032`, before any stage runs, rather than by the run plan. A candidate withheld at L4 or by a never-send path records its reason on the policy decision row (`block_code`: `level_unavailable` or `policy_never_send`); no ledger entry is written for it, because no request is built (issue #250).
- What the vault scanner compares against, per level. The vault is per project and holds every name that an L2 or L3 scan of the project renamed. At L2 and L3 every request body is compared with all of it, unchanged. An L1 payload is not compared with the vault (`LevelPlan.names_retained`): L1 renames nothing by definition, and before this rule the first L1 scan of a project passed while every L1 scan after an L2 or L3 scan was blocked, so the outcome depended on history rather than on the payload. The secret, personal-data, domain-term, budget and aggregation scanners run at every level. Test: `tests/unit/privacy/test_egress_scanners.py::test_an_l1_payload_keeps_names_by_definition_and_is_not_compared_with_the_vault`.
- The "negative" consequence above was observed on the KavachBank sample: most whole-file L2 requests were blocked. The causes were a renamer gap and a matcher false positive, both fixed rather than tolerated. The JavaScript renamer kept an internal shorthand key in clear (`{ exportStatement }` became `{ exportStatement: fn_1 }`), which put an original in the payload contrary to I6; the key now takes the binding's token, and is expanded with a key in clear only when that name is public in the file. And the stub label `unresolved` contained the client variable `resolved`; inside a word the tool writes, only an original equal to the whole word is a hit. Tests: `tests/privacy/test_pseudonymise_survival.py::test_the_egress_vault_scanner_passes_every_payload_the_pseudonymiser_makes` and `tests/unit/privacy/test_egress_scanners.py::test_an_original_inside_a_word_the_tool_writes_is_not_a_hit_but_the_word_itself_is`. After the fix, KavachBank scans at L1, L2 and L3 in one project, in any order, recorded no blocked payload (CLI with the mock provider, and through the API of `codekavach serve`).
- The same matcher rule cost reviews wherever CodeKavach's own text used an ordinary word. The payload header said `codekavach payload`, so a function with a variable called `payload` was never sent; a stub that ended in `returns value` failed every caller of `f(value)`; and a variable called `schema` in one file blocked every other request of the scan on the `json_schema` of the provider's envelope. The check was right (invariant I6 does not ask who wrote a word), so the text changed: the header, the stub labels and every clause of a stub summary are now one long word each (`codekavach_payload`, `returns_value`, `argument_0_flows_to_return`), and the delimiter lines, the reference token and the adapter's constants are masked for the content scanners like the rubric and the JSON keys already were. An argument is counted from zero in a word of its own, because `param_0` is also the form of a stand-in. An original that equals one of the long words is still a hit. Tests: `tests/integration/test_context_rounds.py::test_a_parameter_named_like_a_word_of_the_request_costs_no_review` and `tests/unit/llm/test_request_words.py`.

- The default slice strategy at L3 is `taint_path` (issue #247). The first release cut every L3 slice from one function, so a flow that crosses a function boundary was shown without its source, and the reviewer could only see a one-line summary of the other half. Measured on the bundled fixtures with the mock provider, before and after:

  | Fixture | Strategy | Path findings that show both source and sink | Distinct lines disclosed | Estimated tokens | Files touched |
  |---|---|---|---|---|---|
  | kavachbank | `enclosing_function` | 4 of 6 | 74 | 1,079 | 8 |
  | kavachbank | `taint_path` | 6 of 6 | 68 | 1,133 | 9 |
  | ledgerly | `enclosing_function` | 1 of 2 | 41 | 461 | 3 |
  | ledgerly | `taint_path` | 2 of 2 | 37 | 561 | 3 |
  | shopfront | `enclosing_function` | 5 of 5 | 33 | 1,981 | 1 |
  | shopfront | `taint_path` | 5 of 5 | 33 | 829 | 1 |

  The share of functions touched did not change on any of the three. The cost is that one payload may now hold code of more than one file, so a provider can link two functions that it saw apart before. Because the disclosed lines did not rise, the `bank-strict` profile keeps the same default; an operator who wants no cross-function payload sets `privacy.slice.default_strategy = "enclosing_function"`. The effect on the verdicts of a real model was not measured: the mock provider's verdicts depend on the payload hash alone and say nothing about quality.
- Context rounds (issue #247). A wider slice that a model asks for is built by the same steps as the first one, from the start, and gets its own hash, guard decision and ledger entry; `docs/ARCHITECTURE.md` section 7.1 lists the checks. A file whose policy is stricter than the level of the candidate is refused, not sent at another level, because one payload has one level. Callers are cut around the call site and capped at two, entry points first; a type is given as signatures only; a configuration value is never given, because its content is client data without a code structure that the redactor can rely on. Names first seen in a round are numbered in the order in which the rounds of a scan arrive, so with several workers the stand-ins of these names (never those of a first payload) may differ between two runs (I5 holds for every first payload).

- Review at L0 (issue #241). A finding at L0 is reviewed by the provider named in `llm.local_provider`, and by no other; without that setting it is withheld as before. With it, L0 and a hosted default provider no longer give `CK-CFG-032`. [ADR-0038](0038-a-local-model-reviews-what-may-not-leave.md) has the rules.

## Links

- `docs/ARCHITECTURE.md` sections 1 and 6.1
- `docs/reference/privacy-levels.md`
- Issue #250 (E25-02)
