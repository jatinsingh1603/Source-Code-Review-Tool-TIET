# Names that got out of a published benchmark

Arm: **blind** (the privacy layer was told of no name). Corpus: `llm-redactor-wl4`, 300 code samples with 1118 marked names, https://github.com/jayluxferro/llm-redactor. No model was asked and nothing was sent.

Produced 2026-12-24T19:03:10+00:00 with version 0.1.0.dev0, commit 1f0cb3ffba47 by `codekavach eval redaction --level L1 --level L2 --level L3`.

Leaked marks, of those in samples that were not blocked (95% interval). *Exact*: the marked text stands in the payload. *Partial*: one of its telling words does.

| Level | Exact | Partial | Exact or partial | Of the marks in the lines sent | Blocked samples |
| --- | --- | --- | --- | --- | --- |
| L1 | 692 of 794 (87.2%, 84.6% to 89.4%) | 7 of 794 (0.9%, 0.4% to 1.8%) | 699 of 794 (88.0%, 85.6% to 90.2%) | 699 of 794 (88.0%, 85.6% to 90.2%) | 81 of 300 (27.0%, 22.1% to 32.4%) |
| L2 | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 81 of 300 (27.0%, 22.1% to 32.4%) |
| L3 | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 0 of 794 (at most 0.5%) | 0 of 572 (at most 0.6%) | 81 of 300 (27.0%, 22.1% to 32.4%) |

A blocked sample sent nothing. That is safe and it is no success: the sample was not reviewed either, and its marks are in none of the rates.

## Why samples were blocked

| Level | Reason | Code | Samples | Forms |
| --- | --- | --- | ---: | --- |
| L1 | in a kind of file that is not prepared for a model | `privacy_slice_language` | 81 | graphql 27, log 27, md 27 |
| L2 | in a kind of file that is not prepared for a model | `privacy_slice_language` | 81 | graphql 27, log 27, md 27 |
| L3 | in a kind of file that is not prepared for a model | `privacy_slice_language` | 81 | graphql 27, log 27, md 27 |

## By kind of name (exact or partial)

| Kind | L1 | L2 | L3 |
| --- | --- | --- | --- |
| api_key | 27 of 55 (49.1%, 35.4% to 62.9%) | 0 of 55 (at most 6.5%) | 0 of 55 (at most 6.5%) |
| database_name | 106 of 110 (96.4%, 91.0% to 99.0%) | 0 of 110 (at most 3.3%) | 0 of 110 (at most 3.3%) |
| email | 5 of 27 (18.5%, 6.3% to 38.1%) | 0 of 27 (at most 12.8%) | 0 of 27 (at most 12.8%) |
| hostname | 82 of 82 (100.0%, 95.6% to 100.0%) | 0 of 82 (at most 4.4%) | 0 of 82 (at most 4.4%) |
| internal_function | 41 of 55 (74.6%, 61.0% to 85.3%) | 0 of 55 (at most 6.5%) | 0 of 55 (at most 6.5%) |
| org_name | 138 of 138 (100.0%, 97.4% to 100.0%) | 0 of 138 (at most 2.6%) | 0 of 138 (at most 2.6%) |
| person | 0 of 27 (at most 12.8%) | 0 of 27 (at most 12.8%) | 0 of 27 (at most 12.8%) |
| project_name | 164 of 164 (100.0%, 97.8% to 100.0%) | 0 of 164 (at most 2.2%) | 0 of 164 (at most 2.2%) |
| table_name | 136 of 136 (100.0%, 97.3% to 100.0%) | 0 of 136 (at most 2.7%) | 0 of 136 (at most 2.7%) |

## By form of file

| Level | Form | Samples | Blocked | Marks | Leaked |
| --- | --- | ---: | ---: | ---: | ---: |
| L1 | Dockerfile | 27 | 0 | 81 | 81 |
| L1 | go | 27 | 0 | 54 | 54 |
| L1 | graphql | 27 | 27 | 0 | 0 |
| L1 | log | 27 | 27 | 0 | 0 |
| L1 | md | 27 | 27 | 0 | 0 |
| L1 | py | 110 | 0 | 468 | 373 |
| L1 | sql | 55 | 0 | 191 | 191 |
| L2 | Dockerfile | 27 | 0 | 81 | 0 |
| L2 | go | 27 | 0 | 54 | 0 |
| L2 | graphql | 27 | 27 | 0 | 0 |
| L2 | log | 27 | 27 | 0 | 0 |
| L2 | md | 27 | 27 | 0 | 0 |
| L2 | py | 110 | 0 | 468 | 0 |
| L2 | sql | 55 | 0 | 191 | 0 |
| L3 | Dockerfile | 27 | 0 | 81 | 0 |
| L3 | go | 27 | 0 | 54 | 0 |
| L3 | graphql | 27 | 27 | 0 | 0 |
| L3 | log | 27 | 27 | 0 | 0 |
| L3 | md | 27 | 27 | 0 | 0 |
| L3 | py | 110 | 0 | 468 | 0 |
| L3 | sql | 55 | 0 | 191 | 0 |
