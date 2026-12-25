# The privacy tier

`tests/privacy/` holds the tests that prove the six privacy invariants of `docs/ARCHITECTURE.md` (I1 to I6) on the real code. Every module here gets the `privacy` marker from the directory, so `make privacy` (`pytest -m privacy`, hypothesis profile `ci`) runs exactly this tier, and `make privacy-nightly` runs it with the deep `nightly` profile.

What belongs here: a test that fails when an invariant is weakened, on the real pipeline or the real module, including property tests and planted-violation self-tests. What does not: detection quality and leakage numbers, which are measured by the evaluation harnesses (`codekavach eval detection`, `codekavach eval leakage`) and reported, not asserted.

Rules:

- A new privacy control adds a case here in the same change, or names the existing module that covers it.
- New modules are named `test_i<N>_<slug>.py` when they prove one invariant. Older modules keep their names; the tables below say which invariant each one proves.
- Every module under `tests/privacy/` appears in exactly one row below, and every row names an existing module. `tests/unit/repo/test_privacy_index.py` checks both.

## Invariants

| Invariant | What it says | Modules |
|---|---|---|
| I1 | Only the egress transport opens connections to model endpoints. | `test_i1_single_egress.py`, `test_cli_no_network.py`, `test_cli_static_imports.py`, `test_core_offline.py`, `test_network_blocked.py`, `test_secret_detectors_offline.py`, `test_import_purity.py`, `test_no_telemetry_deps.py`, `test_provider_endpoints.py`, `test_command_provider.py` |
| I2 | The LLM layer sees sanitised payloads only. | `test_i2_static_guard.py`, `test_i2_payload_only.py`, `test_recorded_payload.py`, `test_plan_structure.py`, `test_scoped_store.py`, `test_import_contracts.py` |
| I3 | The vault and the salt stay local. | `test_vault_locality.py`, `test_exposure_no_plaintext.py`, `test_pipeline_salt_locality.py`, `test_state_file_modes.py`, `test_log_redaction_properties.py`, `test_ingest_remote_url.py` |
| I4 | A broken privacy step fails closed, for that candidate only. | `test_i4_fail_closed.py`, `test_fail_closed_pipeline.py`, `test_timeout_fail_closed.py`, `test_egress_guard.py`, `test_redaction_invariants.py`, `test_context_loop.py` |
| I5 | The same salt and input give the same payloads; another salt changes every pseudonym. | `test_i5_determinism.py`, `test_pseudonym_determinism.py` |
| I6 | No original of four or more characters reaches the ledger or a payload. | `test_i6_ledger.py`, `test_pseudonymise_survival.py`, `test_canary_zero_leak.py`, `test_structured_files.py`, `test_structure_perturbations.py`, `test_role_hints.py`, `test_taint_stubs.py`, `test_long_files.py`, `test_public_names_in_imports.py`, `test_callbacks.py`, `test_token_headers.py`, `test_l4_no_client_text.py`, `test_renamer_fuzz.py`, `test_renamer_corpus.py`; `test_guard_false_blocks.py` holds that the check refuses next to nothing that is clean |

## Other privacy controls

| Control | Modules |
|---|---|
| Ledger tamper evidence | `test_ledger_tamper.py`, `test_ledger_seal.py` |
| External engines are isolated (repository configuration hidden, no secret-shaped value in the child, loopback only where namespaces work) | `test_engine_isolation.py` |
| A check of what changed asks no model and opens no connection, whatever is configured | `test_hook_no_network.py` |
| What a coding assistant is told over MCP: by tier, within the policy, and recorded or not told | `test_mcp_exit.py` |
| Git runs no program that the scanned repository names, and fetches nothing for it | `test_hostile_git_repository.py` |
| Copies of registered code and registered values do not leave, and a store that cannot be trusted stops egress | `test_protected_content.py` |
| Findings at L0 go to the model on the client's network only, and no failure or answer of it reaches a hosted one | `test_local_routing.py` |
| Several judging models each get their own consent, guard and ledger entry, and one payload at the level of the strictest | `test_consensus_models.py` |
| What reviewers write about findings, and in decisions of the team, reaches no payload and no file of a scan | `test_reviewer_words.py` |
| Policy can only tighten | `test_policy_floor.py` |
| The guard suite bites (planted defects fail named tests) | `test_guard_bites.py`, `test_mutation_harness.py` |
| Minimisation does not quietly cost findings | `test_level_differential.py` |
| Neither a model's verdict nor a suppression or baseline entry removes a finding (fingerprint sets equal with and without them) | `test_findings_are_never_dropped.py` |
| The tier itself (marker and hypothesis profiles) | `test_tier_marker.py`, `test_hypothesis_profile.py` |
| The attestation states a missing ledger as not checked and a cut one as broken | `test_attestation_chain.py` |
| Detection recall on the canary corpus does not fall below its record, per placement class | `test_canary_detection.py` |
| The renamers' grammars are the recorded ones | `test_grammar_pins.py` |

## Not yet here

Issue #256 also asks for a 95 per cent coverage floor for `codekavach.privacy` (the privacy tier alone covers far less today, so the floor needs new tests first) and a release helper that refuses to tag without a green privacy run (which needs a recorded run, and CI is off). Both are open. `test_engine_isolation.py` checks what CodeKavach hands each engine; a run of the real engines against a hostile configuration belongs in the nightly tier.
