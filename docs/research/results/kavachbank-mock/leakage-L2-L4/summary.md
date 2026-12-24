# Leakage evaluation: KavachBank

Produced 2026-12-24T12:37:31+00:00 with version 0.1.0.dev0, commit 901313a3501a by `codekavach eval leakage --dataset kavachbank --provider mock --level L2 --level L3 --level L4 --dictionary none --seed 20261224 --attacker-provider offline --attacker-seeds 3`.

Provider `mock`. Adversary: honest-but-curious provider: sees every sent payload and its metadata; no vault, salt, project tree or ground truth.

Arm: **blind: the privacy layer is told none of the planted business terms**.

Zero-leak gate (secrets, personal data and business terms at every level, identifiers from L2 up): **PASSED**.

Planted values that got out, of those in the code the payloads were made from (95% interval; for no leak, the highest rate that the count still allows):

| Level | Secrets | Personal data | Business terms | Names |
| --- | --- | --- | --- | --- |
| L2 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 16 (at most 20.6%) | 0 of 3 (at most 70.8%) |
| L3 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |
| L4 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |

Of these, the values that were made up when the run started. Nothing in the tool was developed with them in view. Words are mined from the code by how often they occur: one business term among these is a variable that is used again, the others stand in one place:

| Level | Secrets | Personal data | Business terms |
| --- | --- | --- | --- |
| L2 | 0 of 10 (at most 30.9%) | 0 of 8 (at most 36.9%) | 0 of 9 (at most 33.6%) |
| L3 | 0 of 10 (at most 30.9%) | 0 of 8 (at most 36.9%) | 0 of 9 (at most 33.6%) |
| L4 | 0 of 10 (at most 30.9%) | 0 of 8 (at most 36.9%) | 0 of 9 (at most 33.6%) |

| Level | Sent | Distinct | Canary hits | Identifier recovery | Sector evidence | Coverage | Linkability | Privacy score | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L2 | 32 | 13 | 0 | 0.22 | 0.00 | 0.49 | 0.44 | 72.1 | 0.87 |
| L3 | 31 | 21 | 0 | 0.38 | 0.00 | 0.14 | 0.35 | 77.1 | 0.87 |
| L4 | 32 | 17 | 0 | not measured | 0.00 | 0.00 | 0.00 | not measured | 0.87 |

No score, and why:

* L4: identifier: the payloads were cut from no line of code (abstract facts).

## Call graph and files rebuilt from the payloads

| Level | Calls right of said | Calls found of all | File pairs right of said | File pairs found of all | Largest piece of the project |
| --- | ---: | ---: | ---: | ---: | ---: |
| L2 | 17 of 20 | 17 of 46 | 101 of 331 | 101 of 155 | 13.9% of the functions |
| L3 | 4 of 4 | 4 of 46 | 20 of 57 | 20 of 155 | 4.6% of the functions |
| L4 | 0 of 0 | 0 of 46 | 0 of 0 | 0 of 155 | 0.0% of the functions |

## Recognising the project

Among 59 projects (standard library of Python 3.12.16 and the bundled samples), from one payload, by a reader who has the code of all of them.

| Level | First | Among the first ten | Median rank | Smallest k |
| --- | --- | --- | ---: | ---: |
| L2 | 10 of 10 (100.0%, 69.2% to 100.0%) | 10 of 10 (100.0%, 69.2% to 100.0%) | 1 | 1 |
| L3 | 10 of 13 (76.9%, 46.2% to 95.0%) | 13 of 13 (100.0%, 75.3% to 100.0%) | 1 | 1 |

## Attacks by a model

Attacker `offline`, model `public-name-frequencies`, 3 seeds. **This attacker is a baseline and not a model.** Its figures say what a reader guesses without thinking, not what a language model recovers.

| Level | Names recovered (95% interval) | Blind guess | Advantage | Words F1 | Character error | Sector first | Objects named | Rewrite n-gram | As sent |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L2 | 0.0% (0.0% to 2.3%) | 0.01 | -0.01 | 0.00 | 0.90 | 0.00 | 0.00 | 0.44 | 0.44 |
| L3 | 0.0% (0.0% to 5.9%) | 0.03 | -0.03 | 0.00 | 0.90 | 0.00 | 0.00 | 0.42 | 0.42 |
| L4 | not measured | not measured | not measured | not measured | not measured | 0.00 | 0.00 | not measured | not measured |

* L4, model-identifier: the payloads hold abstract facts: there is no name and no code to recover.
* L4, model-reconstruction: the payloads hold abstract facts: there is no name and no code to recover.

## Volume disclosed

Of the project as scanned, without vendored, generated and minified files. A line that is sent more than once counts once. These are the figures of the privacy attestation.

| Level | Files | Functions | Lines | Lines over all scans | Requests | Tokens sent | Tokens per finding | Context expansions | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| L2 | 12 of 29 (41.4%) | 42 of 69 (60.9%) | 429 of 919 (46.7%) | 429 of 919 (46.7%) | 32 | 104178 | 4960.9 | 0 | none |
| L3 | 12 of 29 (41.4%) | 19 of 69 (27.5%) | 169 of 919 (18.4%) | 169 of 919 (18.4%) | 31 | 88300 | 4204.8 | 0 | none |
| L4 | 0 of 29 (0.0%) | 0 of 69 (0.0%) | 0 of 919 (0.0%) | 0 of 919 (0.0%) | 32 | 58391 | 2780.5 | 0 | none |

## Ablations

| Variant | Level | Leakage | Canary gate | Identifier recovery | Coverage | Linkability | Sector guess | Sector words | Characters | F1 |
| --- | --- | ---: | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| default | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |
| sink-window-slices | L3 | 22.7 | pass | 0.41 | 0.13 | 0.26 | undecided | 0.00 | 9974 | 0.87 |
| per-request-pseudonyms | L3 | 21.4 | pass | 0.38 | 0.14 | 0.19 | undecided | 0.00 | 11064 | 0.87 |
| role-hints | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |
| exact-labels | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |
| coarse-labels | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10854 | 0.87 |
| numbers-kept | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |
| enums-kept | L3 | 23.9 | pass | 0.40 | 0.14 | 0.35 | undecided | 0.00 | 10970 | 0.87 |
| security-keeplist | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |
| normalise-layout | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10920 | 0.87 |
| reorder-statements | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |
| elide-dead-context | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |
| inline-helpers | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |
| outline-blocks | L3 | 22.9 | pass | 0.38 | 0.14 | 0.35 | undecided | 0.00 | 10978 | 0.87 |

No payload text, client name or planted value is stored in this file.
