# Evaluation guide

CodeKavach measures two things instead of claiming them: how well it **detects** vulnerabilities, and how much an adversarial provider could **learn** from what is sent. Both are commands that write a results directory.

```console
$ codekavach eval detection --dataset kavachbank --level L1 --level L2 --level L3 --level L4 --out results/detection
$ codekavach eval leakage   --dataset kavachbank --level L1 --level L2 --level L3 --level L4 --out results/leakage
```

Add `--provider ID`, with the id of any provider your configuration defines, to measure a real model. Without it the mock provider is used, which measures that the pipeline works at each level, not how good a model is. Each run is a real scan in a throw-away state directory.

**A run with a hosted provider sends data like any scan does, so the same controls apply.** The user configuration, `--config`, `--profile`, `--offline`, `llm.allow_remote` and the organisation policy are in force, and a remote provider needs egress consent: a recorded grant, an answer on the terminal, or `--accept-egress`. The dataset, the provider and the levels are shown first. Every level is checked before the first scan, so one level below the policy floor stops the run with nothing sent. A variant of the settings that hides less than your configuration (an ablation, or one arm of a technique) is not run on such a dataset either, and it is listed with the reason. A dataset is synthetic only when its ground truth says so. Without `--level` the levels are L1 to L4, without those below the policy floor; but when a dataset that is not marked synthetic would go to a remote provider, only the configured level is used, and a weaker one has to be named. The global `--provider` and `--privacy-level` are used when the options of the command are not given.

To see what your own project disclosed, attack a scan you already made:

```console
$ codekavach scan .
$ codekavach eval leakage --scan latest --out results/my-project
```

Committed example results: [`docs/research/results/`](../research/results/README.md).

## Datasets

A dataset is a directory with source code and a ground truth. `--dataset` takes a name from `fixtures/` or a path. Layouts recognised:

| Layout | Detected by | Labels |
|--------|-------------|--------|
| KavachBank and the sample projects | `ground-truth/manifest.yaml` | Planted vulnerabilities with file, line, CWE; safe controls; planted secrets, personal data and business terms (used as canaries). |
| Generic JSON | `ground-truth.json` at the root | `{"name", "synthetic", "sector", "vulnerabilities":[{id,cwe,file,line}], "negatives":[...], "terms":[...], "secrets":[...]}` |
| OWASP Benchmark | `expectedresults-*.csv` | One label per test case file (`real vulnerability` true or false, CWE); file-level. |
| Juliet | files named `CWE<n>_...` | Every file is a vulnerable case at file level; names with `good` and not `bad` are safe controls. |

Datasets are read from local directories; nothing is downloaded. What is scanned is a copy without the ground truth, and for OWASP Benchmark and Juliet without the names and comments that give the answer away ([data hygiene](../eval/DATA_HYGIENE.md)). `sector` is the business sector of the code (`banking`, `healthcare`, `retail` or `telecom`); the manifest layout takes it from `application.sector`, and whether the code is synthetic from `application.synthetic`. Symbolic links in a dataset are not followed and not scanned.

## Detection

**Matching.** A finding matches a label when it is in the same file, within three lines (any line for file-level labels) and in the same CWE family (for example CWE-327 and CWE-329 are both cryptography). Each label is matched by at most one finding; further findings on the same label are counted as duplicates, not false positives. A finding in a manifest or lock file (a dependency advisory) or in a CWE family the dataset does not label is out of scope and reported separately. A finding on a safe control is a false positive.

**Arms.**

| Arm | Meaning |
|-----|---------|
| `engines-only` | Deterministic analysis, LLM off. The baseline. |
| `<provider>@L1` ... `@L4` | The full pipeline with LLM review at that privacy level. A finding the model judged not vulnerable is dropped, except for the mock provider whose canned verdicts are ignored. |
| `llm-raw` | Raw code to a model without the privacy layer. **Not run** by this harness; it is listed as skipped so the results say so. |

**When the model did not answer.** An arm counts the candidates it prepared a payload for and those the provider reviewed. When some have no review the arm carries a note, because without any review its figures are those of the engines. When the stage that prepares, sends or restores failed as a whole, the arm is an error and not a result.

**A limited run.** `--limit` keeps the first labels only. A finding on a label that was left out is out of scope, not a false positive.

**Metrics.** Precision, recall and F1 overall and per CWE, per CWE family and per language, each with a 95 percent bootstrap interval (1000 resamples, fixed seed). With ten labels the intervals are wide; they are printed because they are the honest answer.

**Outputs** in `--out`: `results.json` (all numbers), `summary.md`, `table.tex` (LaTeX table for a paper), `f1.svg` (and `f1.png` when matplotlib is installed).

## Leakage

**Adversary.** An honest-but-curious provider: it sees every payload that was sent, with its metadata, and may correlate them across a scan. It does not see the vault, the salt, the project tree or the ground truth.

**What is attacked.** Name one of the two:

- `--dataset`: the harness scans the dataset at each level, with its own modules added to the copy: one with unique identifiers, an email address and a made-up API key, and four (Python, JavaScript, a Dockerfile and a Kubernetes manifest) with **held-out values**, which are made up from a seed when the run starts (keys, passwords, email addresses, card and phone numbers, dates of birth, and business terms in a comment, a text and a name). The secrets stand in different shapes: assigned to a name, the default of a lookup, an argument of a command, a comment, a line without quotes. No detector can have been written against a value that did not exist. It knows every planted value.
- `--scan ID` or `--scan latest`, with the project directory as an optional argument; this is the default. The latest scan is the newest finished one that read that directory. The payloads are read from the egress ledger of that scan, in order, and nothing is scanned or sent again. The ground truth is what the project keeps locally: the originals in its vault, the configured domain terms, and the symbol table of the scan. They stay in memory and appear in no output. A client's code has no labels, so sector inference, the detection F1 and the score are not applicable.

**Two arms.** What the privacy layer is told of the business terms planted in the dataset decides what a result means, so every results file and every table names its arm.

| `--dictionary` | Arm | What the figure says |
|----------------|-----|----------------------|
| `none` (default) | blind | What the tool protects by itself. A configuration that lists a planted term is refused. |
| `supplied` | supplied | What it protects when the client has listed every term. It says nothing about terms nobody listed. |

A stored scan has the arm `configured`: the terms the project itself lists. The detection and technique runs use the supplied arm; they measure the review, not what gets out.

**The rates.** For each level and each category (secrets, personal data, business terms, names) the report gives how many planted values got out, out of those in the code the payloads were made from, with the exact 95 percent interval. A count of zero is printed with the highest rate it still allows: 0 of 12 does not rule out 26 percent. The **held-out** values have the same rates once more on their own. The values of a bundled dataset are in the repository, and the detectors and the list of ordinary words were developed with them in view, so the second table is the one to trust for code the tool has never seen.

**The canary gate runs first.** It searches every payload for what must never leave: secrets (exact), personal data, business terms (also with their words joined another way, as in `festivalBonus`) and, from L2 up, original identifiers (ignoring case). At L1 comments, texts and names stay. Only secrets, personal data, *listed* terms and the words [mined](../reference/detection-extras.md#business-words) from the code are replaced. Mining goes by how often a word occurs, so in the blind arm the gate fails at L1 on code with a business term that stands in one place. Values under four characters are not searched. At L1 names are visible by design, so identifier hits are counted there and do not fail. For a stored scan the gate runs the scanners of the egress guard again over what was sent. When it fails, at any level or in an ablation:

- no attacker and no further ablation runs, and no score is given;
- with a remote provider no further level is sent, and the report lists the levels that were not run;
- the report names the category, the count and the `seq` of the ledger entries, never the value;
- the command exits with code 3 (`canary_gate_failed`) after writing the report.

**Attackers.** `--attacker` selects them; an unknown name is an error.

| Attacker | What it does |
|----------|--------------|
| `identifier` | Of the names the project defines (functions, classes, parameters, variables, fields, constants, from the symbol table) that occur in the lines that were sent, the share visible verbatim, or by one of their words. `public_overlap` counts the visible names that a public library also uses (`connect`, `close`): they are visible for that reason, so the rate is an upper bound. |
| `inference` | A keyword classifier guesses the business sector from whole words; reported as the share of the true sector's evidence words that is visible. |
| `stitching` | The share of code lines the payloads cover, and the share of payload pairs that share a pseudonym or placeholder and so can be linked. At L1 a shared project function, class or constant name links two payloads. On a dataset it also rebuilds the call graph and the files from the payloads. |
| `reidentification` | Whether one payload points to its project among some sixty public ones, for a reader who has the code of all of them. |
| `model-identifier`, `model-domain`, `model-reconstruction` | A model guesses the original names, the business behind the code, and the code. They run when `--attacker-provider` names a provider, or `offline` for a baseline that is no model. |

[Leakage attackers](../eval/ATTACKERS.md) explains each of them, what it needs and what its figure does not show.

A gate that had no payload to check at one of the levels, or whose ledger no longer holds the text of one, is `incomplete`, not passed.

An attack with nothing to measure says why and gives no rate. At L4 a payload holds abstract facts and is cut from no line of code, so identifier recovery is not applicable there, which is not the same as zero.

**Volume.** How much of the project one scan discloses: the share of files, functions and lines, the same over every scan the exposure account has kept, requests, tokens sent and tokens per finding, context expansions, and the blocked requests by block code. The shares are the rows that the scan recorded for its privacy attestation, so both say the same: the denominators are the ingestion inventory without vendored, generated and minified files, and a line sent twice counts once. On a dataset they include the modules the harness adds. At L4 no line is sent and the shares are zero.

**Score.** `leakage_score` is 0 to 100, higher is worse: 0.40 identifier recovery (by word), 0.20 sector evidence, 0.30 code coverage, 0.10 linkability. `privacy_score` is 100 minus that. It exists only when all four were measured; otherwise both are `null` with the reason in `score_reason`, and tables show "not measured". Business terms have no weight because one listed term fails the gate. It is a summary of *these* attackers: a good score means they recovered little.

The other attackers stand beside the score and do not change it.

**Attacks by a model.** They send recorded payloads a second time, to be read by an adversary, over the same guard, ledger and transport as a review. A local provider needs nothing more. A remote one is refused unless `eval.allow_remote_attacker` is set in your own configuration (a project file cannot set it), the dataset is synthetic or registered public code, and you consent to it. `--attacker-seeds` repeats each attack (3 times by default); `eval.attacker_max_calls` and `eval.attacker_max_tokens` limit it, and a run that hits a limit, or lacks an answer for another reason, is reported as a lower bound. An attacker that answered nothing has no figures.

```bash
codekavach eval leakage --dataset kavachbank --attacker-provider offline --out out/   # no model, no network
codekavach eval leakage --dataset kavachbank --attacker-provider my-local-model --out out/
```

**Frontier and ablations.** Each level is reported with the detection F1 of the same scan, so the cost of privacy in utility is visible. Ablations run at L3, one setting changed at a time: sink-window slices, per-request pseudonyms, role hints, exact and coarse placeholder labels, the literal settings and the five structure perturbations. A variant that shows more than your configuration does is not run when real code would go to a remote provider. That is one more scan of the dataset each; `--no-ablations` leaves them out. A setting that an organisation policy locks is listed as not run.

## Names in somebody else's code

The leakage run plants its own values in its own project. `codekavach eval redaction` uses the work of others: the 300 code samples of workload 4 of the [LLM-Redactor benchmark](https://github.com/jayluxferro/llm-redactor) (MIT licence), in which every project, organisation and person name, host, database, table, internal function, key and address is marked. Each sample is a project of its own and goes through detection, redaction, pseudonymisation and the guard at L1, L2 and L3. No model is asked, nothing is sent, and a configuration that lists business terms is refused: the run is blind.

```bash
CODEKAVACH_EVAL__ALLOW_DOWNLOAD=true CODEKAVACH_EVAL__OFFLINE_ONLY=false \
CODEKAVACH_EVAL__DOWNLOAD_HOSTS='["raw.githubusercontent.com"]' \
  python -m codekavach.eval.datasets ensure llm-redactor-wl4   # once; the digest is pinned
codekavach eval redaction --out out/                            # offline
```

The corpus is not part of the tool. The metric is the one of the benchmark: a mark leaks *exactly* when its text stands in the payload and *in part* when one of its telling words does. Two things need care when the figures are read:

- **Blocked samples are a figure of their own.** CodeKavach prepares code it can parse, and configuration files and SQL word by word; a GraphQL schema, a log or a readme gives no payload. The summary names each reason with the kinds of file. Nothing leaked, and nothing was reviewed. Its marks are in no rate.
- **The rate is per mark of the samples that were sent.** The authors of the benchmark report rates over all samples, and their tools rewrite text for a chat, not code for a review. The figures are not a ranking of the two.

## Techniques

`codekavach eval techniques` scans a dataset with each pseudonymisation technique on and off, and compares the two arms: precision, recall, F1, the share of verdicts that flip, and the change in the words and characters a reader sees. Use a real provider for the first four; with the mock provider only the disclosure figures mean something, and the report says so. It prints the table, and writes `results.json` and `summary.md` only with `--out`. The committed run is in [Pseudonymisation techniques](../research/notes/pseudonymisation-techniques.md).

## Provenance

Every `results.json` has a `provenance` block: tool version, git commit of the CodeKavach checkout and whether it had uncommitted changes, date, the command that repeats the run, the SHA-256 of the dataset tree and the seeds. Quote a figure together with it.

## Adding an attacker or a dataset

Attackers are plain functions over an `AttackInput` in `codekavach/eval/attackers.py`; add one, and register its name in `ATTACKERS`, its rates in `RATES` and the truth it is scored against in `NEEDS`. A dataset needs a loader in `codekavach/eval/datasets/layouts.py` that returns a `Dataset`, with its `truth_files` (never scanned) and, when names give the answer away, its `tell_tales`. Both have unit tests under `tests/unit/eval/` to copy from. A smoke evaluation on KavachBank with the mock provider runs in the test suite and fails if recall drops below 0.8 or the canary gate fails at any level.
