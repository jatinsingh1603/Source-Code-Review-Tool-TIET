# Leakage evaluation: KavachBank

Produced 2026-12-24T12:33:32+00:00 with version 0.1.0.dev0, commit 901313a3501a by `codekavach eval leakage --dataset kavachbank --provider mock --level L1 --level L2 --level L3 --level L4 --dictionary none --seed 20261224 --no-ablations`.

Provider `mock`. Adversary: honest-but-curious provider: sees every sent payload and its metadata; no vault, salt, project tree or ground truth.

Arm: **blind: the privacy layer is told none of the planted business terms**.

Zero-leak gate (secrets, personal data and business terms at every level, identifiers from L2 up): **FAILED**.

Values that must never leave were found in payloads. No attack was run and no score is given. The table names what was found by category, never by value; the numbers are the `seq` of the requests in the egress ledger.

| Level | Category | Found | Occurrences | Ledger seq |
| --- | --- | --- | ---: | --- |
| L1 | term | held-out term in a comment | 3 | 17, 19, 21 |
| L1 | term | held-out term in a comment | 3 | 17, 19, 21 |
| L1 | term | held-out term in a text | 3 | 17, 19, 21 |
| L1 | term | held-out term in a text | 3 | 17, 19, 21 |
| L1 | term | held-out term in a name | 3 | 17, 19, 21 |
| L1 | term | held-out term in a JavaScript comment | 4 | 1, 7, 9, 39 |
| L1 | term | held-out term in a JavaScript text | 4 | 1, 7, 9, 39 |
| L1 | term | held-out term in a JavaScript text | 4 | 1, 7, 9, 39 |
| L1 | identifier | canary table | 1 | 23 |

Planted values that got out, of those in the code the payloads were made from (95% interval; for no leak, the highest rate that the count still allows):

| Level | Secrets | Personal data | Business terms | Names |
| --- | --- | --- | --- | --- |
| L1 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 8 of 16 (50.0%, 24.7% to 75.3%) | 1 of 3 (33.3%, 0.8% to 90.6%) |
| L2 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 16 (at most 20.6%) | 0 of 3 (at most 70.8%) |
| L3 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |
| L4 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |

L1 keeps names by definition, so a name at L1 is counted and does not fail.

Of these, the values that were made up when the run started. Nothing in the tool was developed with them in view. Words are mined from the code by how often they occur: one business term among these is a variable that is used again, the others stand in one place:

| Level | Secrets | Personal data | Business terms |
| --- | --- | --- | --- |
| L1 | 0 of 10 (at most 30.9%) | 0 of 8 (at most 36.9%) | 8 of 9 (88.9%, 51.7% to 99.7%) |
| L2 | 0 of 10 (at most 30.9%) | 0 of 8 (at most 36.9%) | 0 of 9 (at most 33.6%) |
| L3 | 0 of 10 (at most 30.9%) | 0 of 8 (at most 36.9%) | 0 of 9 (at most 33.6%) |
| L4 | 0 of 10 (at most 30.9%) | 0 of 8 (at most 36.9%) | 0 of 9 (at most 33.6%) |

| Level | Sent | Distinct | Canary hits | Identifier recovery | Sector evidence | Coverage | Linkability | Privacy score | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L1 | 29 | 13 | 27 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L2 | 32 | 13 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L3 | 31 | 21 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L4 | 32 | 17 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |

No score, and why:

* L1: the canary gate failed.
* L2: the canary gate failed.
* L3: the canary gate failed.
* L4: the canary gate failed.

## Volume disclosed

Of the project as scanned, without vendored, generated and minified files. A line that is sent more than once counts once. These are the figures of the privacy attestation.

| Level | Files | Functions | Lines | Lines over all scans | Requests | Tokens sent | Tokens per finding | Context expansions | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| L1 | 12 of 29 (41.4%) | 42 of 69 (60.9%) | 429 of 919 (46.7%) | 429 of 919 (46.7%) | 29 | 97092 | 4623.4 | 0 | none |
| L2 | 12 of 29 (41.4%) | 42 of 69 (60.9%) | 429 of 919 (46.7%) | 429 of 919 (46.7%) | 32 | 104178 | 4960.9 | 0 | none |
| L3 | 12 of 29 (41.4%) | 19 of 69 (27.5%) | 169 of 919 (18.4%) | 169 of 919 (18.4%) | 31 | 88300 | 4204.8 | 0 | none |
| L4 | 0 of 29 (0.0%) | 0 of 69 (0.0%) | 0 of 919 (0.0%) | 0 of 919 (0.0%) | 32 | 58391 | 2780.5 | 0 | none |

No payload text, client name or planted value is stored in this file.
