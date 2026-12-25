# Evaluation results

Small, code-free summaries produced by `codekavach eval detection`, `eval leakage`, `eval redaction` and
`eval techniques`.
They contain counts, rates and hashes only; no source text, no payload and no secret value.

## `kavachbank-mock/`

Runs on the KavachBank synthetic fixture with the **mock** provider, offline, from clean commits. Every
`results.json` records its own command, commit, date, dataset hash and seeds under `provenance`.
A slow test repeats the leakage runs and fails when these files no longer describe the code.

| Directory | What it is | Made |
| --- | --- | --- |
| `.` and `techniques/` | detection arms, and pseudonymisation techniques one at a time | 2026-12-25, commit `adb07155` |
| `leakage/` | blind, L1 to L4: what the tool protects when it is told nothing | the same |
| `leakage-L2-L4/` | blind, L2 to L4 with the ablations: the attacks, which do not run while a level leaks | the same |
| `leakage-supplied/` | supplied, L1 to L4: the list of planted terms was given | the same |

One command repeats these runs and the one of `llm-redactor-wl4/`, and replaces the files here and the
copies the dashboard shows as sample results. It takes 15 to 45 minutes and needs a clean checkout:

```bash
uv run python tools/research/publish_results.py
```

The runs one by one:

```text
codekavach eval detection --dataset kavachbank --level L1 --level L2 --level L3 --level L4 --out DIR
codekavach eval techniques --out DIR
codekavach eval leakage --dataset kavachbank --seed 20261224 --level L1 --level L2 --level L3 --level L4 --no-ablations --out DIR
codekavach eval leakage --dataset kavachbank --seed 20261224 --attacker-provider offline --level L2 --level L3 --level L4 --out DIR
codekavach eval leakage --dataset kavachbank --seed 20261224 --attacker-provider offline --dictionary supplied --level L1 --level L2 --level L3 --level L4 --no-ablations --out DIR
```

### Corrections of 2026-12-24

The leakage results published before this date said "zero leak" for every level. That was true of the
run and misleading about the tool, and the figures are replaced:

* **The privacy layer had the answer key.** The harness listed every planted business term in the
  term file that the privacy layer reads. (It never listed the planted secrets.) That such a term is not
  found in a payload shows that a listed term is removed and nothing else. The default run is now
  **blind**: no planted value is listed, and a configuration that lists one is refused.
* **L1 fails the gate.** 10 of the 18 planted business terms in the code that was sent went out. L1 keeps
  comments, texts and names by design. No planted secret and no planted personal datum went out. The failure
  is published and the gate is unchanged. In the first blind run (commit `d3a845b2`) all 16 of that time went
  out; since then the tool recognises words that stand in many places of the code as business words. That
  does not help a term that stands in one place: of the eleven terms made up for the run, the ten that stand
  in one place went out, and the eleventh, a variable that is used again, did not.
* **L2, L3 and L4 pass blind**, with values made up from a seed when the run starts, so that no detector
  can have been written against them.
* **Zero is given with what it allows.** "0 of 12" is printed with the highest rate that the count does not
  rule out (26.5 percent). The planted values are few, so these bounds are wide.
* **The planted secrets were too easy** (corrected on 2026-12-25). "No secret went out at L1" stood here while
  27 of the 55 API keys of `llm-redactor-wl4/` went out, all in `ENV` lines of Dockerfiles. The harness had
  planted secrets only after an equals sign in Python and JavaScript. It now plants them in a Dockerfile, a
  Kubernetes manifest, a fallback, a flag and a comment too, and L1 finds them there. The shapes were
  chosen together with the detector for them, so this shows that they are covered and not that every shape is.
  A password that nothing names, such as the third argument of a call, still goes out at L1, and none is planted.
* **The earlier claim is kept under its own name**: the `leakage-supplied/` run lists every term. It answers
  what a client gets who has listed every term, and is not a result about the tool alone.

How to read the rest honestly:

* The mock provider gives canned verdicts, and the harness ignores them when deciding what is
  reported. The L1 to L4 detection arms therefore equal the engines-only arm: they show that the
  privacy layer does not break the pipeline, not how well a model reviews code. Run the same
  command with `--provider agentrouter` (or any real provider) to measure a model.
* The labelled set is 10 planted vulnerabilities and 10 safe controls. The confidence intervals are
  wide for that reason and are printed as such.
* Leakage is measured against an honest-but-curious provider that sees every sent payload. At L1
  names remain visible by design; they are counted in identifier recovery and do not fail the gate.
  When the gate fails no attack is run.
* A rate that was not measured is `null` with a reason, never zero. L4 payloads are abstract facts,
  not lines of code, so identifier recovery does not apply and L4 has no score.
* Identifier recovery counts only the names in the code that was sent. Results published before
  2026-12-23 counted the names of whole files and are not comparable.
* The privacy score fell while the review became more complete: 85.7 at L2 and 87.9 at L3 on 2026-12-23
  (commit `8d3d7109`), 76.9 and 82.1 the next morning (`d3a845b2`), 72.1 and 77.1 at noon (`901313a3`), and
  73.8 and 81.0 now, with more files in the project and more values planted in it. The
  first figures were not safer: a finding whose code held a listed term inside a name was left out of the
  review, so its code was not counted. Since `6d5198ef` a finding that says something is missing, such as an
  access check, sends the whole function, because a model dismissed real flaws without it. That is a
  disclosure the setting L3 has now and did not have before.
* The attack by a model was run with the `offline` attacker, **which is a baseline and no model**. Its low
  figures say nothing about what a language model recovers. No run with a model is published.
* A payload can be traced to KavachBank by a reader who has its source: at L2 every payload, at L3 17 of
  20, among 59 public projects. Replacing names does not hide a project that is known.
* The attackers are heuristic (verbatim and sub-word identifier recovery, a keyword sector
  classifier, line coverage and pseudonym linkability). A low score means these attackers
  recovered little, not that no attacker could.
* The `llm-raw` detection arm is not run.

## `llm-redactor-wl4/`

`codekavach eval redaction` at commit `adb07155`: the 300 code samples of workload 4 of the
[LLM-Redactor benchmark](https://github.com/jayluxferro/llm-redactor), in which its authors marked every
private name. No model, nothing sent, no name listed. The corpus is fetched with a pinned digest and is not
in this repository; these files hold counts only.

* L1: 672 of 794 marked names went out, exactly or in part. L2 and L3: 0 of 794 (at most 0.5 percent).
* At commit `1f0cb3ff` it was 699. The 27 are the API keys in Dockerfiles, which L1 sent as written. The
  fault was found in this benchmark and mended, so the row of the API keys (0 of 55 at L1) is no longer a test
  with material the tool has not met.
* The addresses of the benchmark are at `example.org` and `example.com`, which the tool takes for examples
  and not for personal data. What L1 hides of them are the names of people, because they occur often. The
  five that count as leaked in part are the word `example`.
* 81 of the 300 samples are blocked at every level because they are GraphQL, log or Markdown text, which is
  not prepared for a model. Blocked samples sent nothing and were not reviewed. They are no success, and their
  names are in none of the rates.
* Earlier runs blocked more: 185 samples at L2 and L3 at commit `d3a845b2`, 22 of them by a false alarm about
  the word `email` in Python code, and 163 at `901313a3`, before SQL and Dockerfiles were prepared. The
  rate at L1 rose from 81.8 to 88.0 percent with it, because L1 keeps the names in SQL and Dockerfiles.
* The rates of the benchmark's authors are over all 300 samples and other methods. They are not
  comparable with these.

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
