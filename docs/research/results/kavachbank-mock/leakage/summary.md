# Leakage evaluation: KavachBank

Produced 2026-12-25T06:26:21+00:00 with version 0.1.0.dev0, commit adb0715559e3 by `codekavach eval leakage --dataset kavachbank --provider mock --level L1 --level L2 --level L3 --level L4 --dictionary none --seed 20261224 --no-ablations`.

Provider `mock`. Adversary: honest-but-curious provider: sees every sent payload and its metadata; no vault, salt, project tree or ground truth.

Arm: **blind: the privacy layer is told none of the planted business terms**.

Zero-leak gate (secrets, personal data and business terms at every level, identifiers from L2 up): **FAILED**.

Values that must never leave were found in payloads. No attack was run and no score is given. The table names what was found by category, never by value; the numbers are the `seq` of the requests in the egress ledger.

| Level | Category | Found | Occurrences | Ledger seq |
| --- | --- | --- | ---: | --- |
| L1 | term | held-out term in a comment | 8 | 33, 35, 37, 39, 41, 43, 45, 47 |
| L1 | term | held-out term in a comment | 8 | 33, 35, 37, 39, 41, 43, 45, 47 |
| L1 | term | held-out term in a text | 8 | 33, 35, 37, 39, 41, 43, 45, 47 |
| L1 | term | held-out term in a text | 8 | 33, 35, 37, 39, 41, 43, 45, 47 |
| L1 | term | held-out term in a name | 8 | 33, 35, 37, 39, 41, 43, 45, 47 |
| L1 | term | held-out term in a JavaScript comment | 8 | 15, 17, 19, 21, 23, 25, 93, 95 |
| L1 | term | held-out term in a JavaScript text | 8 | 15, 17, 19, 21, 23, 25, 93, 95 |
| L1 | term | held-out term in a JavaScript text | 8 | 15, 17, 19, 21, 23, 25, 93, 95 |
| L1 | term | held-out term in a Dockerfile | 10 | 61, 63, 65, 67, 139, 141, 151, 153, 165, 167 |
| L1 | term | held-out term in a manifest | 8 | 3, 5, 57, 59, 73, 75, 159, 173 |
| L1 | identifier | canary table | 1 | 49 |

Planted values that got out, of those in the code the payloads were made from (95% interval; for no leak, the highest rate that the count still allows):

| Level | Secrets | Personal data | Business terms | Names |
| --- | --- | --- | --- | --- |
| L1 | 0 of 20 (at most 16.8%) | 0 of 11 (at most 28.5%) | 10 of 18 (55.6%, 30.8% to 78.5%) | 1 of 3 (33.3%, 0.8% to 90.6%) |
| L2 | 0 of 20 (at most 16.8%) | 0 of 11 (at most 28.5%) | 0 of 18 (at most 18.5%) | 0 of 3 (at most 70.8%) |
| L3 | 0 of 19 (at most 17.6%) | 0 of 11 (at most 28.5%) | 0 of 15 (at most 21.8%) | 0 of 3 (at most 70.8%) |
| L4 | 0 of 14 (at most 23.2%) | 0 of 9 (at most 33.6%) | 0 of 12 (at most 26.5%) | 0 of 3 (at most 70.8%) |

L1 keeps names by definition, so a name at L1 is counted and does not fail.

Of these, the values that were made up when the run started. Nothing in the tool was developed with them in view. Words are mined from the code by how often they occur: one business term among these is a variable that is used again, the others stand in one place:

| Level | Secrets | Personal data | Business terms |
| --- | --- | --- | --- |
| L1 | 0 of 19 (at most 17.6%) | 0 of 10 (at most 30.9%) | 10 of 11 (90.9%, 58.7% to 99.8%) |
| L2 | 0 of 19 (at most 17.6%) | 0 of 10 (at most 30.9%) | 0 of 11 (at most 28.5%) |
| L3 | 0 of 18 (at most 18.5%) | 0 of 10 (at most 30.9%) | 0 of 11 (at most 28.5%) |
| L4 | 0 of 13 (at most 24.7%) | 0 of 8 (at most 36.9%) | 0 of 9 (at most 33.6%) |

| Level | Sent | Distinct | Canary hits | Identifier recovery | Sector evidence | Coverage | Linkability | Privacy score | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L1 | 89 | 21 | 82 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L2 | 86 | 21 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L3 | 90 | 31 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |
| L4 | 33 | 18 | 0 | not measured | not measured | not measured | not measured | not measured | 0.87 |

No score, and why:

* L1: the canary gate failed.
* L2: the canary gate failed.
* L3: the canary gate failed.
* L4: the canary gate failed.

## Volume disclosed

Of the project as scanned, without vendored, generated and minified files. A line that is sent more than once counts once. These are the figures of the privacy attestation.

| Level | Files | Functions | Lines | Lines over all scans | Requests | Tokens sent | Tokens per finding | Context expansions | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| L1 | 20 of 31 (64.5%) | 43 of 70 (61.4%) | 554 of 955 (58.0%) | 554 of 955 (58.0%) | 89 | 255021 | 4250.4 | 0 | none |
| L2 | 20 of 31 (64.5%) | 43 of 70 (61.4%) | 554 of 955 (58.0%) | 554 of 955 (58.0%) | 86 | 251461 | 4191.0 | 0 | none |
| L3 | 20 of 31 (64.5%) | 20 of 70 (28.6%) | 291 of 955 (30.5%) | 291 of 955 (30.5%) | 90 | 244131 | 4068.8 | 0 | none |
| L4 | 0 of 31 (0.0%) | 0 of 70 (0.0%) | 0 of 955 (0.0%) | 0 of 955 (0.0%) | 33 | 60264 | 2739.3 | 0 | none |

No payload text, client name or planted value is stored in this file.
