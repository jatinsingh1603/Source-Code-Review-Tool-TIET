# Detection evaluation: KavachBank

Produced 2026-12-24T12:30:31+00:00 with version 0.1.0.dev0, commit 901313a3501a by `codekavach eval detection --dataset kavachbank --provider mock --level L1 --level L2 --level L3 --level L4`.

Dataset layout `kavachbank`, 10 labelled vulnerabilities, 10 safe controls, synthetic: True.

| Arm | Findings | TP | FP | FN | Precision (95% CI) | Recall (95% CI) | F1 (95% CI) |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| engines-only | 58 | 10 | 3 | 0 | 76.9 (53.8-100.0) | 100.0 (100.0-100.0) | 87.0 (70.0-100.0) |
| mock@L1 | 58 | 10 | 3 | 0 | 76.9 (53.8-100.0) | 100.0 (100.0-100.0) | 87.0 (70.0-100.0) |
| mock@L2 | 58 | 10 | 3 | 0 | 76.9 (53.8-100.0) | 100.0 (100.0-100.0) | 87.0 (70.0-100.0) |
| mock@L3 | 58 | 10 | 3 | 0 | 76.9 (53.8-100.0) | 100.0 (100.0-100.0) | 87.0 (70.0-100.0) |
| mock@L4 | 58 | 10 | 3 | 0 | 76.9 (53.8-100.0) | 100.0 (100.0-100.0) | 87.0 (70.0-100.0) |
| llm-raw | skipped | | | | raw code is never sent by this harness; run it by hand on synthetic fixtures only | | |

Method: matcher: same file, line window 3, same CWE family; llm_filter: findings the LLM judged not vulnerable are dropped, except for the mock provider, whose canned verdicts are ignored; precision: in-scope findings only; out-of-scope findings are counted separately; bootstrap: 1000 resamples of tp/fp/fn units, seed 20260101, 95 percent
