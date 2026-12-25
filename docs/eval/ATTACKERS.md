# Attackers of the leakage evaluation

`codekavach eval leakage` measures what leaves the machine, by attacking the payloads the way a reader who keeps them could. This page says for each attacker what it is given, what it is scored against, what the figure means and what it does not show. How to run them is in the [evaluation guide](../guide/evaluation.md).

A reader of these figures should keep three limits in mind. An attacker that recovers little shows that *this* attacker recovers little. Every attacker here gets the payloads of one scan; none gets a second source, such as the client's public web site. And a figure belongs to its arm: blind or supplied.

## What each attacker needs

An attacker that lacks the truth it is scored against does not run. Asked for by name with `--attacker`, that is an error (`truth_missing`); otherwise its entry is `not_applicable` with the reason. An entry never shows zero for something that was not measured.

| Attacker | Truth it needs | Not applicable |
|----------|----------------|----------------|
| `canary` | planted values, or the vault and the listed terms of a stored scan | |
| `identifier` | symbol table | L4 |
| `inference` | sector of the dataset | stored scans |
| `stitching` | symbol table; for the graph also the call graph and the replaced names | the graph for stored scans |
| `reidentification` | the scanned source | L4, stored scans |
| `model-identifier` | the replaced names | L1 (nothing is replaced), L4 (no name is sent), stored scans |
| `model-domain` | `ground-truth/domain.yaml` | a dataset without that file, stored scans |
| `model-reconstruction` | the scanned source | L1 (the code is in clear), L4, stored scans |

## canary

Not an attack but the gate before the others: it searches every payload for planted secrets, personal data, business terms and, from L2 up, original names. One hit ends the evaluation. See the evaluation guide for the arms and the held-out values, which also have a rate of their own.

## identifier

The share of the project's own names, in the lines that were sent, that a payload shows whole (`exact_rate`) or by one of their words (`subword_rate`). Names that a public library also uses count as visible, so the figure is an upper bound of what the tool lets through and says nothing about what a clever reader could work out.

## inference

A keyword list guesses the business sector. The rate is the share of the true sector's evidence words that is visible. It is deliberately simple; `model-domain` is the harder test.

## stitching

*Coverage* is the share of code lines the payloads show and *linkability* the share of payload pairs that share a pseudonym or placeholder. On a dataset the attacker also **rebuilds** the project from the text of the payloads alone:

- **call edges**: caller and callee pairs, compared with the call graph of the scan, as precision and recall;
- **file groups**: pairs of functions said to be in one file, from the file labels, compared with the symbol table;
- **largest component**: the share of the project's functions that hang together in the largest piece of the rebuilt graph.

The ablation `per-request-pseudonyms` records the same component share and linkability for fresh names in every request, which is what one name per scan has to be compared with. The reader is a set of patterns and no parser, so the figures are a lower bound.

## reidentification

Can a payload be traced to its project by a reader who has the code of many? Code is reduced to its shape (comments dropped, texts and numbers levelled, names that are not public levelled), and the project competes with the packages of the Python standard library and the bundled sample projects. Reported are the share of payloads that rank the project first (`top1_rate`) and among the first ten, the median rank, and `k`, the number of projects that fit a payload at least as well as the true one.

This holds only for a project whose code the reader already has, for example an open-source one or a leaked one. Replacing names does not hide it, and the figures say so: a high rate here is expected at every level that sends code. The background is small, so the rate among many thousands of projects would be lower.

## model-identifier

For every pseudonym the attacker is asked for the original name. It gets up to four payloads together, so that it sees one name in several places, and up to 25 pseudonyms per question. The question states the pseudonym scheme and the public names in the code, because both are public. Under each seed the payloads are grouped and ordered anew.

| Figure | Meaning |
|--------|---------|
| `exact` | the guess has the same words in the same order, whatever the style (`loanDesk` and `loan_desk` are equal) |
| `subtoken_f1` | F1 of the words of the guess against the words of the name |
| `character_error_rate` | edit distance over the length of the name, at most 1 |
| `by_kind` | the three figures for functions, classes, variables, parameters, fields, modules and constants |
| `floor` | the same figures for the commonest public name of each kind, which needs no payload |
| `one_guess_advantage` | (attack - floor) / (1 - floor): 0 is no better than the blind guess, 1 is every name |

A pseudonym without an answer counts as not recovered. A name is averaged over the seeds and the intervals are bootstrapped over the names; where every name has the same score the exact binomial interval stands in for it, because resampling equal values has no width. Without protection the rate is 1.0 by construction, since a reader of names in clear has them all, so that is stated and not measured.

## model-domain

The attacker reads up to twelve payloads and gives up to three labels, best first, for the sector, the kind of organisation and the purpose of the software, from closed lists of fifteen each, then up to ten business objects and a short description. The labels are scored as right first and right among the first three, the objects as the share named, and the description by a **judge** that compares it with the reference and fills in a rubric of four criteria with 0 to 3 points. The judge sees the two descriptions and no payload.

The result names the rubric version and the judge model. The judge is the attacker's own model. Nobody has compared its points with those of people, so `human_agreement` is `not collected`: read the rubric score as an indication and the labels as the measurement.

## model-reconstruction

The attacker is asked for the original code of a payload. The rewrite is compared with the true lines by the four components of CodeBLEU, each on its own: n-grams, n-grams with keywords weighted, syntax subtrees and data flow. The same four are given for the payload **as it was sent**. Only the difference is what the attacker added: structure is sent on purpose, so syntax and data flow are high before any attack.

Up to ten payloads are tried per level, chosen by their hash; `payloads_not_tried` counts the rest.

## Who carries out the model attacks

`--attacker-provider` names a configured provider or `offline`. Without it the model attacks are `not_requested`.

- **A provider.** The requests are built from the hashes of payloads that the scan recorded; the texts are read from its ledger, so nothing the scan did not send can be in them. They go through the same egress guard, ledger and transport as a review, and the guard blocks a question that holds an original. The closed lists of labels are wording of the tool and are not compared with the client's names; in a question about a configuration file or SQL the public words of the format are not either, as in the review of that file. A payload that the guard blocked is never part of a question. A remote provider needs `eval.allow_remote_attacker = true` in your own configuration, a dataset that is synthetic or registered public code, and consent that names the number of requests.
- **`offline`.** No model. It answers with common public names, a keyword classifier and the payload unchanged, always the same. It exists so that the whole chain runs in continuous integration and gives a baseline. **Its low figures say nothing about what a language model recovers**, and the report prints that beside them.

`eval.attacker_max_calls` and `eval.attacker_max_tokens` limit each attack at each level. When a limit is reached the rest goes unasked. That, a question the guard blocked and an answer that cannot be read all leave a question without an answer: the entry then has `lower_bound: true` and the report says how many and why. An attacker that fails three times in a row is not asked again at that level. An attack in which no question at all was answered has the status `no_answer` and no figures, because a rate of zero from a server that is down would read as protection.

## What is kept

Results hold scores, counts, the provider and model, the version and SHA-256 of the wording, the seeds and the budget. Guesses, original names and rewritten code stay in memory while the attack runs and are then dropped. The vault answers comparisons and never hands a name to the evaluation. The published wording is in `src/codekavach/eval/prompts/`; other words get a new version.

## Not built

These would strengthen the attack and are not part of the product: an attacker trained on pairs of names and pseudonyms, one that adapts its questions to earlier answers, authorship recognition from style, and comparison by learned embeddings. A result without them is a floor of what a determined reader could do.
