# Leakage evaluation: KavachBank

Produced 2026-12-24T03:04:23+00:00 with version 0.1.0.dev0, commit d3a845b23271 by `codekavach eval leakage --dataset kavachbank --provider mock --level L2 --level L3 --level L4 --dictionary none --seed 20261224 --attacker-provider offline --attacker-seeds 3`.

Provider `mock`. Adversary: honest-but-curious provider: sees every sent payload and its metadata; no vault, salt, project tree or ground truth.

Arm: **blind: the privacy layer is told none of the planted business terms**.

Zero-leak gate (secrets, personal data and business terms at every level, identifiers from L2 up): **PASSED**.

Planted values that got out, of those in the code the payloads were made from (95% interval; for no leak, the highest rate that the count still allows):

| Level | Secrets | Personal data | Business terms | Names |
| --- | --- | --- | --- | --- |
| L2 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 16 (at most 20.6%) | 0 of 3 (at most 70.8%) |
| L3 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |
| L4 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |

| Level | Sent | Distinct | Canary hits | Identifier recovery | Sector evidence | Coverage | Linkability | Privacy score | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L2 | 31 | 13 | 0 | 0.16 | 0.00 | 0.45 | 0.29 | 76.9 | 0.87 |
| L3 | 33 | 22 | 0 | 0.30 | 0.00 | 0.10 | 0.29 | 82.1 | 0.87 |
| L4 | 33 | 19 | 0 | not measured | 0.00 | 0.00 | 0.00 | not measured | 0.87 |

No score, and why:

* L4: identifier: the payloads were cut from no line of code (abstract facts).

## Call graph and files rebuilt from the payloads

| Level | Calls right of said | Calls found of all | File pairs right of said | File pairs found of all | Largest piece of the project |
| --- | ---: | ---: | ---: | ---: | ---: |
| L2 | 17 of 20 | 17 of 46 | 101 of 290 | 101 of 155 | 13.9% of the functions |
| L3 | 3 of 3 | 3 of 46 | 10 of 18 | 10 of 155 | 3.1% of the functions |
| L4 | 0 of 0 | 0 of 46 | 0 of 0 | 0 of 155 | 0.0% of the functions |

## Recognising the project

Among 59 projects (standard library of Python 3.12.16 and the bundled samples), from one payload, by a reader who has the code of all of them.

| Level | First | Among the first ten | Median rank | Smallest k |
| --- | --- | --- | ---: | ---: |
| L2 | 10 of 10 (100.0%, 69.2% to 100.0%) | 10 of 10 (100.0%, 69.2% to 100.0%) | 1 | 1 |
| L3 | 11 of 14 (78.6%, 49.2% to 95.3%) | 14 of 14 (100.0%, 76.8% to 100.0%) | 1 | 1 |

## Attacks by a model

Attacker `offline`, model `public-name-frequencies`, 3 seeds. **This attacker is a baseline and not a model.** Its figures say what a reader guesses without thinking, not what a language model recovers.

| Level | Names recovered (95% interval) | Blind guess | Advantage | Words F1 | Character error | Sector first | Objects named | Rewrite n-gram | As sent |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L2 | 0.2% (0.0% to 0.7%) | 0.01 | -0.01 | 0.00 | 0.90 | 0.00 | 0.00 | 0.43 | 0.43 |
| L3 | 0.0% (0.0% to 6.6%) | 0.02 | -0.02 | 0.00 | 0.91 | 0.00 | 0.00 | 0.39 | 0.39 |
| L4 | not measured | not measured | not measured | not measured | not measured | 0.00 | 0.00 | not measured | not measured |

* L4, model-identifier: the payloads hold abstract facts: there is no name and no code to recover.
* L4, model-reconstruction: the payloads hold abstract facts: there is no name and no code to recover.

## Volume disclosed

Of the project as scanned, without vendored, generated and minified files. A line that is sent more than once counts once. These are the figures of the privacy attestation.

| Level | Files | Functions | Lines | Lines over all scans | Requests | Tokens sent | Tokens per finding | Context expansions | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| L2 | 11 of 29 (37.9%) | 42 of 69 (60.9%) | 401 of 919 (43.6%) | 401 of 919 (43.6%) | 31 | 83133 | 3778.8 | 0 | none |
| L3 | 12 of 29 (41.4%) | 18 of 69 (26.1%) | 142 of 919 (15.4%) | 142 of 919 (15.4%) | 33 | 81849 | 3720.4 | 0 | none |
| L4 | 0 of 29 (0.0%) | 0 of 69 (0.0%) | 0 of 919 (0.0%) | 0 of 919 (0.0%) | 33 | 55746 | 2533.9 | 0 | none |

## Ablations

| Variant | Level | Leakage | Canary gate | Identifier recovery | Coverage | Linkability | Characters | F1 |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| default | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7762 | 0.87 |
| sink-window-slices | L3 | 14.2 | pass | 0.24 | 0.10 | 0.17 | 7538 | 0.87 |
| per-request-pseudonyms | L3 | 15.1 | pass | 0.30 | 0.10 | 0.00 | 7838 | 0.87 |
| role-hints | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7762 | 0.87 |
| numbers-kept | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7762 | 0.87 |
| enums-kept | L3 | 18.9 | pass | 0.33 | 0.10 | 0.29 | 7756 | 0.87 |
| security-keeplist | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7762 | 0.87 |
| normalise-layout | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7720 | 0.87 |
| reorder-statements | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7762 | 0.87 |
| elide-dead-context | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7762 | 0.87 |
| inline-helpers | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7762 | 0.87 |
| outline-blocks | L3 | 17.9 | pass | 0.30 | 0.10 | 0.29 | 7762 | 0.87 |

No payload text, client name or planted value is stored in this file.
