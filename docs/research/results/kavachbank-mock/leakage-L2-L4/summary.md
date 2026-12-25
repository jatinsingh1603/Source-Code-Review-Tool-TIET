# Leakage evaluation: KavachBank

Produced 2026-12-25T06:38:58+00:00 with version 0.1.0.dev0, commit adb0715559e3 by `codekavach eval leakage --dataset kavachbank --provider mock --level L2 --level L3 --level L4 --dictionary none --seed 20261224 --attacker-provider offline --attacker-seeds 3`.

Provider `mock`. Adversary: honest-but-curious provider: sees every sent payload and its metadata; no vault, salt, project tree or ground truth.

Arm: **blind: the privacy layer is told none of the planted business terms**.

Zero-leak gate (secrets, personal data and business terms at every level, identifiers from L2 up): **PASSED**.

Planted values that got out, of those in the code the payloads were made from (95% interval; for no leak, the highest rate that the count still allows):

| Level | Secrets | Personal data | Business terms | Names |
| --- | --- | --- | --- | --- |
| L2 | 0 of 20 (at most 16.8%) | 0 of 11 (at most 28.5%) | 0 of 18 (at most 18.5%) | 0 of 3 (at most 70.8%) |
| L3 | 0 of 19 (at most 17.6%) | 0 of 11 (at most 28.5%) | 0 of 15 (at most 21.8%) | 0 of 3 (at most 70.8%) |
| L4 | 0 of 14 (at most 23.2%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |

Of these, the values that were made up when the run started. Nothing in the tool was developed with them in view. Words are mined from the code by how often they occur: one business term among these is a variable that is used again, the others stand in one place:

| Level | Secrets | Personal data | Business terms |
| --- | --- | --- | --- |
| L2 | 0 of 19 (at most 17.6%) | 0 of 10 (at most 30.9%) | 0 of 11 (at most 28.5%) |
| L3 | 0 of 18 (at most 18.5%) | 0 of 10 (at most 30.9%) | 0 of 11 (at most 28.5%) |
| L4 | 0 of 13 (at most 24.7%) | 0 of 8 (at most 36.9%) | 0 of 9 (at most 33.6%) |

| Level | Sent | Distinct | Canary hits | Identifier recovery | Sector evidence | Coverage | Linkability | Privacy score | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L2 | 86 | 21 | 0 | 0.24 | 0.00 | 0.49 | 0.18 | 73.8 | 0.87 |
| L3 | 90 | 31 | 0 | 0.33 | 0.00 | 0.14 | 0.15 | 81.0 | 0.87 |
| L4 | 33 | 18 | 0 | not measured | 0.00 | 0.00 | 0.00 | not measured | 0.87 |

No score, and why:

* L4: identifier: the payloads were cut from no line of code (abstract facts).

## Call graph and files rebuilt from the payloads

| Level | Calls right of said | Calls found of all | File pairs right of said | File pairs found of all | Largest piece of the project |
| --- | ---: | ---: | ---: | ---: | ---: |
| L2 | 24 of 27 | 24 of 46 | 101 of 331 | 101 of 155 | 26.2% of the functions |
| L3 | 8 of 8 | 8 of 46 | 20 of 57 | 20 of 155 | 12.3% of the functions |
| L4 | 0 of 0 | 0 of 46 | 0 of 0 | 0 of 155 | 0.0% of the functions |

## Recognising the project

Among 59 projects (standard library of Python 3.12.16 and the bundled samples), from one payload, by a reader who has the code of all of them.

| Level | First | Among the first ten | Median rank | Smallest k |
| --- | --- | --- | ---: | ---: |
| L2 | 16 of 16 (100.0%, 79.4% to 100.0%) | 16 of 16 (100.0%, 79.4% to 100.0%) | 1 | 1 |
| L3 | 17 of 20 (85.0%, 62.1% to 96.8%) | 20 of 20 (100.0%, 83.2% to 100.0%) | 1 | 1 |

## Attacks by a model

Attacker `offline`, model `public-name-frequencies`, 3 seeds. **This attacker is a baseline and not a model.** Its figures say what a reader guesses without thinking, not what a language model recovers.

| Level | Names recovered (95% interval) | Blind guess | Advantage | Words F1 | Character error | Sector first | Objects named | Rewrite n-gram | As sent |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L2 | 0.2% (0.0% to 0.6%) | 0.01 | -0.01 | 0.00 | 0.90 | 0.00 | 0.00 | 0.59 | 0.59 |
| L3 | 0.5% (0.0% to 1.4%) | 0.03 | -0.02 | 0.01 | 0.90 | 0.00 | 0.00 | 0.52 | 0.52 |
| L4 | not measured | not measured | not measured | not measured | not measured | 0.00 | 0.00 | not measured | not measured |

* L4, model-identifier: the payloads hold abstract facts: there is no name and no code to recover.
* L4, model-reconstruction: the payloads hold abstract facts: there is no name and no code to recover.

## Volume disclosed

Of the project as scanned, without vendored, generated and minified files. A line that is sent more than once counts once. These are the figures of the privacy attestation.

| Level | Files | Functions | Lines | Lines over all scans | Requests | Tokens sent | Tokens per finding | Context expansions | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| L2 | 20 of 31 (64.5%) | 43 of 70 (61.4%) | 554 of 955 (58.0%) | 554 of 955 (58.0%) | 86 | 251461 | 4191.0 | 0 | none |
| L3 | 20 of 31 (64.5%) | 20 of 70 (28.6%) | 291 of 955 (30.5%) | 291 of 955 (30.5%) | 90 | 244131 | 4068.8 | 0 | none |
| L4 | 0 of 31 (0.0%) | 0 of 70 (0.0%) | 0 of 955 (0.0%) | 0 of 955 (0.0%) | 33 | 60264 | 2739.3 | 0 | none |

## Ablations

| Variant | Level | Leakage | Canary gate | Identifier recovery | Coverage | Linkability | Sector guess | Sector words | Characters | F1 |
| --- | --- | ---: | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| default | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15048 | 0.87 |
| sink-window-slices | L3 | 19.0 | pass | 0.35 | 0.13 | 0.11 | retail | 0.00 | 13969 | 0.87 |
| per-request-pseudonyms | L3 | 18.1 | pass | 0.33 | 0.14 | 0.05 | retail | 0.00 | 26372 | 0.87 |
| role-hints | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15312 | 0.87 |
| exact-labels | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15048 | 0.87 |
| coarse-labels | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 14823 | 0.87 |
| numbers-kept | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15048 | 0.87 |
| enums-kept | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 14566 | 0.87 |
| security-keeplist | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15048 | 0.87 |
| normalise-layout | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 14990 | 0.87 |
| reorder-statements | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15048 | 0.87 |
| elide-dead-context | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15048 | 0.87 |
| inline-helpers | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15048 | 0.87 |
| outline-blocks | L3 | 19.0 | pass | 0.33 | 0.14 | 0.15 | retail | 0.00 | 15048 | 0.87 |

No payload text, client name or planted value is stored in this file.
