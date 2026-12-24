# Privacy policy, levels, budgets and the privacy score

This page is for the person who has to approve CodeKavach and for the auditor who reads its report. It describes what is enforced, where, and what is only an indicator.

## Levels

The strictness order is `L1 < L2 < L3 < L4 < L0`. A level is a pipeline mode, defined once in `codekavach.privacy.levels.LEVEL_PLANS`.

| Level | What leaves the machine | Unit | Notes |
|-------|--------------------------|------|-------|
| L0 | Nothing | none | No payload is built. With a non-local provider the `llm-review` stage is removed from the plan; a provider of trust tier `local` may still run. |
| L1 | Code with secrets, personal data and domain terms replaced by typed placeholders | enclosing function | Names and structure are unchanged. |
| L2 | L1 plus consistent pseudonyms for identifiers | enclosing function | |
| L3 | L2 on the minimal slice around the candidate | slice | The default. |
| L4 | Abstract facts only | none | Facts and one closed question, reviewed by `abstract_triage`; a bundle that cannot be proven closed fails the candidate, never downgraded. See `docs/reference/privacy-level-l4.md`. |

### What an L4 payload says

The L4 payload is a bundle of facts built by `codekavach.privacy.ir` (E27-01): where untrusted data enters, which kind of sink it reaches, which sanitisers and guards sit on the way and where, the path's length and number of string concatenations, the framework context and the statement kind of each string on the path (`sql_select`, `shell_command`, `opaque`). Every value comes from a closed, versioned vocabulary, counts are capped at 32, and the bundle is checked against the vocabulary before it is rendered, so it cannot spell a table, a column, a variable or a comment (`tests/privacy/test_l4_no_client_text.py`). The rendered text starts with `# codekavach abstract facts v1`; a stored bundle of another version is refused, never reinterpreted.

L4 does not leak nothing. A sink called through a public library keeps its name (`subprocess.run`, `pickle.loads`), because a reviewer cannot judge a sink it cannot name; any other callee becomes a family token such as `db.execute`. The set of library names across a scan therefore describes the technology stack, and the leakage measurement counts it. `privacy.ir.max_facts`, `privacy.ir.include_guard_facts` and `privacy.ir.include_type_facts` limit what a bundle may say; all three are restricted.

Deviation from the original issue: whole-file units for L1 and L2 are not implemented; the unit is the enclosing function, the largest unit the slicer produces.

A run at a level less strict than the one last consented to asks again (`codekavach privacy consent`); a non-interactive run is refused. `levels.needs_reconsent` states the rule; the consent store already applies it.

## Policy as code

Place `codekavach.policy.toml` in the project root (example: `docs/examples/codekavach.policy.example.toml`). Axes:

- `[[path]]`: glob with `level` or `never_send = true`;
- `[[language]]`: minimum level per language;
- `[[rule]]`: minimum level for a rule id or CWE glob (for example `CWE-89`);
- `[[classification]]`: a tag (such as `pci`) attached to globs, with the level it demands;
- `[provider_tiers]`: minimum level per trust tier.

Resolution is strictest-wins over the settings (already floored by the organisation policy) and every axis of the file; a file can only tighten. `never_send` overrides every level. Errors carry `CK-POL-001` (too large), `CK-POL-002` (not TOML), `CK-POL-003` (invalid content).

Content that was registered with `codekavach privacy protect` is one more axis, `protected_content`: a file with a function that matches is never sent, or held to L4 when the registration says so. Its `rule_key` is `protected_content:block` or `protected_content:l4`; the label stays in the decision artefact.

`codekavach privacy explain <file|candidate-id>` prints each contribution, its source and which one won. Decisions are stored per candidate in the `privacy.policy` artefact as `(level, withheld, rule_key, policy_hash, block_code)`, where `block_code` says why a withheld candidate was withheld (`policy_never_send`, `level_unavailable` or `protected_content`): no path, pattern or language, so the record is safe outside the client environment. The `rule_key` has the shape `<axis>:<index-or-tag>` and matches `^[a-z_]+:[A-Za-z0-9_-]{0,64}$`.

Each egress ledger entry (since schema v2) carries `policy_hash` and `policy_rule_key`, both set or both empty, next to the decision artefact and the attestation.

Since schema v3 an entry also carries `retention_basis`, on what ground anything is known about what the recipient keeps:

| `retention_basis` | Meaning |
|-------------------|---------|
| `local` | The provider is on this machine. |
| `own_server` | Your own server, as its `private` trust tier says. |
| `declared` | A third party for which the configuration declares `zero_retention = true`. |
| `vendor_terms` | A third party whose terms were read; they may allow it to keep requests. |
| `unverified` | A third party whose terms nobody has read. |

It records what was known when the request was made and proves nothing about what the recipient did. With `llm.require_zero_retention` only `local` and providers with `zero_retention = true` are sent anything.

## Exposure budgets

`privacy.egress.aggregation_budget_pct` (default 100, meaning off) is enforced in two places: the egress guard (per scan, in memory) and `privacy-prepare`, which consults an `ExposureAccount` kept in `exposure.json` in the state directory. The account holds, per provider and per scan, the union of disclosed line intervals keyed by an HMAC of the file path, so it contains no path. The ceiling applies to a scan and to the engagement (all scans for that provider); a slice that would pass it is refused with item error `privacy_aggregation_budget`. Cross-slice unlinkability is the existing `privacy.pseudonym.link_mode = "per_request"`; the score reports linkability measured on shared placeholder tokens. Slice-shape uniqueness and cover traffic remain research notes.

## The privacy score

`codekavach.privacy.attestation.build_attestation(state_dir, scan_id, settings)` returns an `Attestation` (Pydantic model). `attestation.to_api()` is the body of `GET /api/v1/scans/{id}/privacy`; `attestation.digest()` is a SHA-256 of its canonical JSON and `attestation.sign(key)` an HMAC over it. `codekavach privacy score` prints it. A scan id the state directory knows nothing about is refused (`UnknownScanError`).

The attestation keeps three answers about the ledger chain apart (`chain_status`; `chain_ok` is `true`, `false` or `null`):

| `chain_status` | Meaning |
|----------------|---------|
| `verified` | The ledger has entries, every entry links to the one before it, and it holds at least the requests and the response tokens the scan's own summary counts. |
| `broken` | An entry does not verify, or the scan's records count requests or response tokens, or hold stored payloads, that no entry accounts for: entries or the whole chain were removed. `chain_reason` says which. |
| `not_checked` | The ledger has no entry and nothing in the scan's records says it should, for example a scan at L0 or without a model. An empty chain proves nothing, so it is never called verified. |

The score has no hidden inputs. Components are points from 0 to 100 and each is labelled **measured**, **indicative** or **not computed**:

| Component | Kind | Definition |
|-----------|------|------------|
| `level_strength` | indicative | weakest payload level: L1 25, L2 50, L3 75, L4 90, L0 100 |
| `disclosure_volume` | measured | 100 - 4 x (union percentage of repository lines disclosed), floor 0 |
| `residual_terms` | measured | 100 when configured domain terms are absent from every ledger payload, 0 when found, 50 when no terms were configured |
| `linkability` | measured | 100 x (1 - share of placeholder tokens that occur in two or more payloads) |
| `budget_usage` | measured or not computed | 100 - usage of the aggregation ceiling, when one is set |
| `ledger_integrity` | measured or not computed | the hash chain verifies; not computed when the ledger has no entry |
| `naming_channel` | not computed | structural and naming leakage; owned by the leakage harness |
| `identifier_recovery`, `reconstruction_similarity`, `domain_inference`, `re_identification`, `authorship_attribution`, `one_guess_leakage` | not computed | attacker metrics measured by the leakage harness, not per scan; listed so that the gap is visible |

Summary: `score = round(0.35 level_strength + 0.30 disclosure_volume + 0.25 residual_terms + 0.10 linkability)`, capped at 40 when a residual term is found, at 50 when the chain is broken and at 60 when the budget is exceeded. A scan that sent nothing into a ledger that verifies scores close to 100. When the ledger has no entry to verify, no summary is given (`privacy_score` is `null`) and the components are listed without one. The summary is a convenience: read the components. A high score does not claim that structure, control flow or the technology stack stayed hidden; the verbatim check does not detect paraphrased or encoded terms.

## Does the suite bite

`tests/privacy/test_guard_bites.py` breaks five named controls on purpose (never-send, strictest-wins, exposure budget, reconsent, L0 review removal) and asserts that each control's check notices. The L1-versus-L3 differential band is `tests/privacy/test_level_differential.py`, and `tests/privacy/test_mutation_harness.py` applies each named defect from `tests/support/mutate.py` and asserts that its tests fail.
