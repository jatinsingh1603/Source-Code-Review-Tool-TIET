# Leakage evaluation: KavachBank

Produced 2026-12-24T02:59:14+00:00 with version 0.1.0.dev0, commit d3a845b23271 by `codekavach eval leakage --dataset kavachbank --provider mock --level L1 --level L2 --level L3 --level L4 --dictionary none --seed 20261224 --no-ablations`.

Provider `mock`. Adversary: honest-but-curious provider: sees every sent payload and its metadata; no vault, salt, project tree or ground truth.

Arm: **blind: the privacy layer is told none of the planted business terms**.

Zero-leak gate (secrets, personal data and business terms at every level, identifiers from L2 up): **FAILED**.

Values that must never leave were found in payloads. No attack was run and no score is given. The table names what was found by category, never by value; the numbers are the `seq` of the requests in the egress ledger.

| Level | Category | Found | Occurrences | Ledger seq |
| --- | --- | --- | ---: | --- |
| L1 | term | term 22 | 4 | 21, 23 |
| L1 | term | term 23 | 4 | 39, 41 |
| L1 | term | term 24 | 2 | 39, 41 |
| L1 | term | term 27 | 2 | 21, 23 |
| L1 | term | term 29 | 3 | 49 |
| L1 | term | term 30 | 2 | 49 |
| L1 | term | term 31 | 4 | 39, 41, 43, 65 |
| L1 | term | held-out term in a comment | 6 | 25, 27, 29, 31, 33, 35 |
| L1 | term | held-out term in a comment | 6 | 25, 27, 29, 31, 33, 35 |
| L1 | term | held-out term in a text | 6 | 25, 27, 29, 31, 33, 35 |
| L1 | term | held-out term in a text | 6 | 25, 27, 29, 31, 33, 35 |
| L1 | term | held-out term in a name | 6 | 25, 27, 29, 31, 33, 35 |
| L1 | term | held-out term in a JavaScript comment | 8 | 1, 3, 9, 11, 13, 15, 45, 47 |
| L1 | term | held-out term in a JavaScript text | 8 | 1, 3, 9, 11, 13, 15, 45, 47 |
| L1 | term | held-out term in a JavaScript text | 8 | 1, 3, 9, 11, 13, 15, 45, 47 |
| L1 | term | held-out term in a JavaScript name | 16 | 1, 3, 9, 11, 13, 15, 45, 47 |
| L1 | identifier | canary function | 1 | 37 |
| L1 | identifier | canary parameter | 2 | 37 |
| L1 | identifier | canary table | 1 | 37 |

Planted values that got out, of those in the code the payloads were made from (95% interval; for no leak, the highest rate that the count still allows):

| Level | Secrets | Personal data | Business terms | Names |
| --- | --- | --- | --- | --- |
| L1 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 16 of 16 (100.0%, 79.4% to 100.0%) | 3 of 3 (100.0%, 29.2% to 100.0%) |
| L2 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 16 (at most 20.6%) | 0 of 3 (at most 70.8%) |
| L3 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |
| L4 | 0 of 11 (at most 28.5%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |

L1 keeps names by definition, so a name at L1 is counted and does not fail.

| Level | Sent | Distinct | Canary hits | Identifier recovery | Sector evidence | Coverage | Linkability | Privacy score | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L1 | 33 | 13 | 91 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L2 | 31 | 13 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L3 | 33 | 22 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L4 | 33 | 19 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |

No score, and why:

* L1: the canary gate failed.
* L2: the canary gate failed.
* L3: the canary gate failed.
* L4: the canary gate failed.

## Volume disclosed

Of the project as scanned, without vendored, generated and minified files. A line that is sent more than once counts once. These are the figures of the privacy attestation.

| Level | Files | Functions | Lines | Lines over all scans | Requests | Tokens sent | Tokens per finding | Context expansions | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| L1 | 11 of 29 (37.9%) | 42 of 69 (60.9%) | 401 of 919 (43.6%) | 401 of 919 (43.6%) | 33 | 89937 | 4088.0 | 0 | none |
| L2 | 11 of 29 (37.9%) | 42 of 69 (60.9%) | 401 of 919 (43.6%) | 401 of 919 (43.6%) | 31 | 83133 | 3778.8 | 0 | none |
| L3 | 12 of 29 (41.4%) | 18 of 69 (26.1%) | 142 of 919 (15.4%) | 142 of 919 (15.4%) | 33 | 81849 | 3720.4 | 0 | none |
| L4 | 0 of 29 (0.0%) | 0 of 69 (0.0%) | 0 of 919 (0.0%) | 0 of 919 (0.0%) | 33 | 55746 | 2533.9 | 0 | none |

No payload text, client name or planted value is stored in this file.
