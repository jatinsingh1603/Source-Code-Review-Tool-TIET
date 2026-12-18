# Privacy levels

The level decides what the prepare stage sends for one candidate and on which unit of code. The decision and its reasons are recorded in [ADR-0010](../adr/0010-privacy-level-semantics.md). The table below is generated from `LEVEL_PLANS` in `src/codekavach/privacy/levels.py`, and `tests/unit/privacy/test_levels.py` fails when the two differ.

Strictness order: L1 < L2 < L3 < L4 < L0. The default is L3. `privacy.level`, `privacy.min_level`, the provider tier floors and a project policy decide the level of each candidate; the strictest wins.

<!-- generated from LEVEL_PLANS: do not edit by hand -->
| Level | Unit | Redact | Pseudonymise | Comments retained | Minimise | Sends code | Description |
|---|---|---|---|---|---|---|---|
| L0 | none | no | no | no | no | no | Nothing leaves the machine; no payload is built. |
| L1 | file | yes | no | yes | no | yes | Typed placeholders for secrets, personal data and domain terms; whole files, code otherwise intact. |
| L2 | file | yes | yes | no | no | yes | Placeholders plus pseudonymised identifiers, on every file of the candidate, whole. |
| L3 | slice | yes | yes | no | yes | yes | Placeholders plus pseudonyms on the minimal slice around the candidate. |
| L4 | none | no | no | no | no | no | Abstract facts from a closed vocabulary and one question; no code line. |
<!-- end of generated table -->

## Units

- **file** (L1, L2): every file the candidate touches, whole. A unit may use 4 times `privacy.slice.max_tokens`. A file over that budget is not truncated: it falls back to the enclosing function, then the sink window, and the slice records `fallback_reason = "over_budget"`.
- **slice** (L3): the minimal slice of the M1 strategies (taint path, backward slice, enclosing function, sink window).
- **none** (L0, L4): no code is sent. At L0 the LLM review stage is dropped unless the provider's trust tier is `local`. At L4 the payload is a closed-vocabulary fact bundle and one question from a fixed set, reviewed by the `abstract_triage` task; see [privacy-level-l4.md](privacy-level-l4.md). A candidate whose facts cannot be proven closed fails with `privacy_validation_failed` and is never downgraded to L3. A never-send path records the block code `policy_never_send`; `level_unavailable` is kept for a level no pipeline delivers, and no level is in that state today.

At L2 and L3 the egress guard blocks any request that still contains an original identifier, literal or secret of four characters or more that the vault holds (invariant I6, enforced by `tests/privacy/test_i6_ledger.py`). At L1 original names and comments are sent by definition, which is why L1 is opt-in and limited by the provider tier floors.

## Numbers in code

At L2 and L3 every numeric literal in code goes through the same rule as a number inside a SQL string: a value is kept when its place and name make it security evidence (a port, a key size, an iteration count, a timeout, a retry count, a file mode, an HTTP status, a bound in a comparison, a small index), and when it is a power of two up to 2**32 or one less than one (a size or a mask). Anything else becomes the power of ten of its magnitude, written in the literal's own form, so `if amount > 50000` is sent as `if param_1 > 10000`, `19.75` as `10.0`, `0x2A` as `0xa` and `5000UL` as `1000UL`. The comparison and the order of magnitude stay; the business figure does not. A finding that turns on an exact business threshold cannot be judged by the model at these levels. Digits inside a string are left to the string shaper; digits inside an interpolation (`f"{50000}"`, `` `${50000}` ``) are code and follow this rule.
