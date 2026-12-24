# Names that got out of a published benchmark

Arm: **blind** (the privacy layer was told of no name). Corpus: `llm-redactor-wl4`, 300 code samples with 1118 marked names, https://github.com/jayluxferro/llm-redactor. No model was asked and nothing was sent.

Produced 2026-12-24T12:50:27+00:00 with version 0.1.0.dev0, commit 901313a3501a by `codekavach eval redaction --level L1 --level L2 --level L3`.

Leaked marks, of those in samples that were not blocked (95% interval). *Exact*: the marked text stands in the payload. *Partial*: one of its telling words does.

| Level | Exact | Partial | Exact or partial | Of the marks in the lines sent | Blocked samples |
| --- | --- | --- | --- | --- | --- |
| L1 | 420 of 522 (80.5%, 76.8% to 83.8%) | 7 of 522 (1.3%, 0.5% to 2.7%) | 427 of 522 (81.8%, 78.2% to 85.0%) | 427 of 522 (81.8%, 78.2% to 85.0%) | 163 of 300 (54.3%, 48.5% to 60.1%) |
| L2 | 0 of 522 (at most 0.7%) | 0 of 522 (at most 0.7%) | 0 of 522 (at most 0.7%) | 0 of 522 (at most 0.7%) | 163 of 300 (54.3%, 48.5% to 60.1%) |
| L3 | 0 of 522 (at most 0.7%) | 0 of 522 (at most 0.7%) | 0 of 522 (at most 0.7%) | 0 of 300 (at most 1.2%) | 163 of 300 (54.3%, 48.5% to 60.1%) |

A blocked sample sent nothing. That is safe and it is no success: the sample was not reviewed either, and its marks are in none of the rates.

## By kind of name (exact or partial)

| Kind | L1 | L2 | L3 |
| --- | --- | --- | --- |
| api_key | 0 of 28 (at most 12.3%) | 0 of 28 (at most 12.3%) | 0 of 28 (at most 12.3%) |
| database_name | 106 of 110 (96.4%, 91.0% to 99.0%) | 0 of 110 (at most 3.3%) | 0 of 110 (at most 3.3%) |
| email | 5 of 27 (18.5%, 6.3% to 38.1%) | 0 of 27 (at most 12.8%) | 0 of 27 (at most 12.8%) |
| hostname | 82 of 82 (100.0%, 95.6% to 100.0%) | 0 of 82 (at most 4.4%) | 0 of 82 (at most 4.4%) |
| internal_function | 41 of 55 (74.6%, 61.0% to 85.3%) | 0 of 55 (at most 6.5%) | 0 of 55 (at most 6.5%) |
| org_name | 56 of 56 (100.0%, 93.6% to 100.0%) | 0 of 56 (at most 6.4%) | 0 of 56 (at most 6.4%) |
| person | 0 of 27 (at most 12.8%) | 0 of 27 (at most 12.8%) | 0 of 27 (at most 12.8%) |
| project_name | 110 of 110 (100.0%, 96.7% to 100.0%) | 0 of 110 (at most 3.3%) | 0 of 110 (at most 3.3%) |
| table_name | 27 of 27 (100.0%, 87.2% to 100.0%) | 0 of 27 (at most 12.8%) | 0 of 27 (at most 12.8%) |

## By form of file

| Level | Form | Samples | Blocked | Marks | Leaked |
| --- | --- | ---: | ---: | ---: | ---: |
| L1 | Dockerfile | 27 | 27 | 0 | 0 |
| L1 | go | 27 | 0 | 54 | 54 |
| L1 | graphql | 27 | 27 | 0 | 0 |
| L1 | log | 27 | 27 | 0 | 0 |
| L1 | md | 27 | 27 | 0 | 0 |
| L1 | py | 110 | 0 | 468 | 373 |
| L1 | sql | 55 | 55 | 0 | 0 |
| L2 | Dockerfile | 27 | 27 | 0 | 0 |
| L2 | go | 27 | 0 | 54 | 0 |
| L2 | graphql | 27 | 27 | 0 | 0 |
| L2 | log | 27 | 27 | 0 | 0 |
| L2 | md | 27 | 27 | 0 | 0 |
| L2 | py | 110 | 0 | 468 | 0 |
| L2 | sql | 55 | 55 | 0 | 0 |
| L3 | Dockerfile | 27 | 27 | 0 | 0 |
| L3 | go | 27 | 0 | 54 | 0 |
| L3 | graphql | 27 | 27 | 0 | 0 |
| L3 | log | 27 | 27 | 0 | 0 |
| L3 | md | 27 | 27 | 0 | 0 |
| L3 | py | 110 | 0 | 468 | 0 |
| L3 | sql | 55 | 55 | 0 | 0 |
