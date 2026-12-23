# Pseudonymisation techniques: what each costs and buys

Measured on `KavachBank` at L3 with the provider `mock`. Produced 2026-12-23T19:34:23+00:00 with version 0.1.0.dev0, commit 2a94e16d98ba with uncommitted changes by `codekavach eval techniques --dataset kavachbank --provider mock --level L3`.

The provider was `mock`, whose answers carry no judgement: this run checks the pipeline and the disclosure figures only. Precision, recall, F1 and verdict flips say nothing about what a model would do with the technique.

Precision, recall and F1 are those of the arm with the technique on; F1 off is the other arm. Verdict flips: the share of candidates reviewed in both arms whose verdict differs. Disclosure: the relative change, on against off, in the number of distinct words and numbers visible, summed over the payloads. Characters: the relative change in the text sent.

| Technique | Precision | Recall | F1 | F1 off | Verdict flips | Disclosure | Characters |
|---|---:|---:|---:|---:|---:|---:|---:|
| Number bucketing | 0.769 | 1.000 | 0.870 | 0.870 | 0.000 | +0.000 | +0.000 |
| Enumeration tokens | 0.769 | 1.000 | 0.870 | 0.870 | 0.000 | -0.009 | +0.002 |
| Security vocabulary keep-list | 0.769 | 1.000 | 0.870 | 0.870 | 0.000 | +0.000 | +0.000 |
| Role hints in pseudonyms | 0.769 | 1.000 | 0.870 | 0.870 | 0.000 | +0.000 | +0.000 |
| Layout normalisation | 0.769 | 1.000 | 0.870 | 0.870 | 0.077 | +0.000 | +0.007 |
| Reordering independent statements | 0.769 | 1.000 | 0.870 | 0.870 | 0.000 | +0.000 | +0.000 |
| Eliding dead context | 0.769 | 1.000 | 0.870 | 0.870 | 0.000 | +0.000 | +0.000 |
| Inlining neutral helpers | 0.769 | 1.000 | 0.870 | 0.870 | 0.000 | +0.000 | +0.000 |
| Outlining neutral blocks | 0.769 | 1.000 | 0.870 | 0.870 | 0.000 | +0.000 | +0.000 |

Without effect here, because no payload of this dataset changed: Number bucketing, Security vocabulary keep-list, Role hints in pseudonyms, Reordering independent statements, Eliding dead context, Inlining neutral helpers, Outlining neutral blocks.

## Number bucketing

Buys: business thresholds and rates are not sent as written. Costs: a finding whose evidence is a specific threshold cannot be judged by the model.

Arm on: `{'privacy': {'literals': {'numeric_mode': 'bucket'}}}`; arm off: `{'privacy': {'literals': {'numeric_mode': 'keep'}}}`.

## Enumeration tokens

Buys: role and status vocabulary is not sent; equal values still compare equal. Costs: authorisation findings lose the meaning of a role name.

Arm on: `{'privacy': {'literals': {'enum_mode': 'pseudonymise'}}}`; arm off: `{'privacy': {'literals': {'enum_mode': 'keep'}}}`.

## Security vocabulary keep-list

Buys: admin, owner and similar generic words help authorisation triage. Costs: a deliberate disclosure of the client's role vocabulary where it is generic.

Arm on: `{'privacy': {'literals': {'security_vocabulary_keeplist': True}}}`; arm off: `{'privacy': {'literals': {'security_vocabulary_keeplist': False}}}`.

## Role hints in pseudonyms

Buys: the model sees which names carry credentials or tainted data. Costs: analysis-derived roles disclose what the local analysis concluded.

Arm on: `{'privacy': {'pseudonym': {'role_hints': True}}}`; arm off: `{'privacy': {'pseudonym': {'role_hints': False}}}`.

## Layout normalisation

Buys: removes the author's indentation and spacing style. Costs: none expected for detection; to be measured.

Arm on: `{'privacy': {'perturb': {'normalise_layout': True}}}`; arm off: `{'privacy': {'perturb': {'normalise_layout': False}}}`.

## Reordering independent statements

Buys: breaks statement-order fingerprints outside the candidate's own code. Costs: context lines move, which may confuse a model reading the slice top to bottom.

Arm on: `{'privacy': {'perturb': {'reorder_independent_statements': True}}}`; arm off: `{'privacy': {'perturb': {'reorder_independent_statements': False}}}`.

## Eliding dead context

Buys: less unrelated code leaves the machine. Costs: the model no longer sees how unrelated lines set the scene; it applies to Python only, a payload in another language is unchanged.

Arm on: `{'privacy': {'perturb': {'elide_dead_context': True}}}`; arm off: `{'privacy': {'perturb': {'elide_dead_context': False}}}`.

## Inlining neutral helpers

Buys: the number and arity of small helpers stop being a fingerprint. Costs: a model reads longer functions than the author wrote; it applies to Python only, a payload in another language is unchanged.

Arm on: `{'privacy': {'perturb': {'inline_neutral_helpers': True}}}`; arm off: `{'privacy': {'perturb': {'inline_neutral_helpers': False}}}`.

## Outlining neutral blocks

Buys: a distinctive block shape stops being a fingerprint. Costs: a model has to follow one more call; it applies to Python only, a payload in another language is unchanged.

Arm on: `{'privacy': {'perturb': {'outline_neutral_blocks': True}}}`; arm off: `{'privacy': {'perturb': {'outline_neutral_blocks': False}}}`.
