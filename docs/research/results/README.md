# Evaluation results

Small, code-free summaries produced by `codekavach eval detection`, `eval leakage` and `eval techniques`.
They contain counts, rates and hashes only; no source text, no payload and no secret value.

## `kavachbank-mock/`

Detection, `leakage/` and `techniques/`: three runs on the KavachBank synthetic fixture with the **mock**
provider, offline, made on 2026-12-23 at commit `8d6fee4a` without uncommitted changes. Every
`results.json` records its own command, commit, date, dataset hash and seeds under `provenance`.
A slow test repeats the leakage run and fails when these files no longer describe the code.

```text
codekavach eval detection --dataset kavachbank --level L1 --level L2 --level L3 --level L4 --out DIR
codekavach eval leakage   --dataset kavachbank --level L1 --level L2 --level L3 --level L4 --out DIR
codekavach eval techniques --out DIR
```

How to read them honestly:

* The mock provider gives canned verdicts, and the harness ignores them when deciding what is
  reported. The L1 to L4 detection arms therefore equal the engines-only arm: they show that the
  privacy layer does not break the pipeline, not how well a model reviews code. Run the same
  command with `--provider agentrouter` (or any real provider) to measure a model.
* The labelled set is 10 planted vulnerabilities and 10 safe controls. The confidence intervals are
  wide for that reason and are printed as such.
* Leakage is measured against an honest-but-curious provider that sees every sent payload. The
  zero-leak gate covers planted secrets, planted personal data and listed business terms at every
  level, and injected canary identifiers from L2 up; at L1 names remain visible by design (they are
  still counted in identifier recovery). When the gate fails no attack is run.
* A rate that was not measured is `null` with a reason, never zero. L4 payloads are abstract facts,
  not lines of code, so identifier recovery does not apply and L4 has no score.
* Identifier recovery counts only the names in the code that was sent. Results published before
  2026-12-23 counted the names of whole files and are not comparable: L1 read 0.73 then and 0.99 now.
* The run of 2026-12-23 at commit `8d3d7109` read better at L2 and L3 (privacy score 85.7 and 87.9,
  now 76.2 and 82.4). It was not safer: a finding whose code held a listed term inside a name was
  left out of the review, so its code was not counted. Those findings are reviewed now: L2 sends 15
  payloads instead of 11 and L3 sends 15 instead of 14, with no canary hit. The slices also changed a
  little, because the taint engine follows more code.
* The attackers are heuristic (verbatim and sub-word identifier recovery, a keyword sector
  classifier, line coverage and pseudonym linkability). A low score means these attackers
  recovered little, not that no attacker could.
* No attacker uses a language model. The `llm-raw` detection arm is not run.

## `kavachbank-agentrouter-L3/`

**A record of an older build, not a result of the current code.** The run was made at commit `3012533e`
on 2026-11-13 and has not been repeated since, because it needs a hosted model. Slicing, redaction and the
matcher have changed since then. The dashboard does not show it.

Detection only, one level, with a real model: provider `agentrouter` (model `gpt-5.6-sol`) at L3 on KavachBank, one run.

| Arm | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| engines-only | 10 | 3 | 0 | 76.9 | 100.0 | 87.0 |
| agentrouter@L3 | 10 | 1 | 0 | 90.9 | 100.0 | 95.2 |

The model, seeing only L3 payloads, removed two of the three engine false positives and lost no true positive. This is one run on ten labels: the 95 percent intervals overlap (F1 70.0-100.0 against 84.2-100.0), so it shows the direction, not a proven gain. No leakage run was made with this provider.
