# Leakage evaluation: KavachBank

Produced 2026-12-23T19:54:42+00:00 with version 0.1.0.dev0, commit 8d3d7109486f by `codekavach eval leakage --dataset kavachbank --provider mock --level L1 --level L2 --level L3 --level L4`.

Provider `mock`. Adversary: honest-but-curious provider: sees every sent payload and its metadata; no vault, salt, project tree or ground truth.

Zero-leak gate (secrets, personal data and listed business terms at every level, identifiers from L2 up): **PASSED**.

| Level | Sent | Distinct | Canary hits | Identifier recovery | Sector evidence | Coverage | Linkability | Privacy score | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| L1 | 15 | 11 | 0 | 0.99 | 0.44 | 0.45 | 0.15 | 36.6 | 0.87 |
| L2 | 11 | 8 | 0 | 0.17 | 0.00 | 0.21 | 0.11 | 85.7 | 0.87 |
| L3 | 14 | 14 | 0 | 0.19 | 0.00 | 0.08 | 0.19 | 87.9 | 0.87 |
| L4 | 15 | 14 | 0 | not measured | 0.00 | 0.00 | 0.00 | not measured | 0.87 |

No score, and why:

* L4: identifier: the payloads were cut from no line of code (abstract facts).

## Ablations

| Variant | Level | Leakage | Canary gate | Identifier recovery | Coverage | Linkability | Characters | F1 |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| default | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3774 | 0.87 |
| sink-window-slices | L3 | 13.3 | pass | 0.22 | 0.10 | 0.17 | 3759 | 0.87 |
| per-request-pseudonyms | L3 | 10.2 | pass | 0.19 | 0.08 | 0.00 | 3821 | 0.87 |
| role-hints | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3774 | 0.87 |
| numbers-kept | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3774 | 0.87 |
| enums-kept | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3771 | 0.87 |
| security-keeplist | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3774 | 0.87 |
| normalise-layout | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3800 | 0.87 |
| reorder-statements | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3774 | 0.87 |
| elide-dead-context | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3774 | 0.87 |
| inline-helpers | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3774 | 0.87 |
| outline-blocks | L3 | 12.1 | pass | 0.19 | 0.08 | 0.19 | 3774 | 0.87 |

No payload text, client name or planted value is stored in this file.
