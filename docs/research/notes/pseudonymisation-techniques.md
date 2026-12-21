# Pseudonymisation techniques: what each costs and buys

Written by `codekavach eval techniques`; do not edit by hand. A row reads "not measured" until the detection harness (E36) has run both arms of the technique on a live provider. Rows marked not implemented have no arm to run yet.

| Technique | Status | Precision | Recall | F1 | Verdict flips | Disclosure change |
|---|---|---|---|---|---|---|
| Number bucketing | not measured | not measured | not measured | not measured | not measured | not measured |
| Enumeration tokens | not measured | not measured | not measured | not measured | not measured | not measured |
| Security vocabulary keep-list | not measured | not measured | not measured | not measured | not measured | not measured |
| Role hints in pseudonyms | not measured | not measured | not measured | not measured | not measured | not measured |
| Layout normalisation | not measured | not measured | not measured | not measured | not measured | not measured |
| Reordering independent statements | not measured | not measured | not measured | not measured | not measured | not measured |
| Eliding dead context | not implemented | not measured | not measured | not measured | not measured | not measured |
| Inlining neutral helpers | not implemented | not measured | not measured | not measured | not measured | not measured |
| Outlining neutral blocks | not implemented | not measured | not measured | not measured | not measured | not measured |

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

Buys: less unrelated code leaves the machine. Costs: not implemented: needs the candidate's taint path in the payload.

Arm on: `{'privacy': {'perturb': {'elide_dead_context': True}}}`; arm off: `{'privacy': {'perturb': {'elide_dead_context': False}}}`.

## Inlining neutral helpers

Buys: the number and arity of small helpers stop being a fingerprint. Costs: not implemented: needs the candidate's taint path in the payload.

Arm on: `{'privacy': {'perturb': {'inline_neutral_helpers': True}}}`; arm off: `{'privacy': {'perturb': {'inline_neutral_helpers': False}}}`.

## Outlining neutral blocks

Buys: a distinctive block shape stops being a fingerprint. Costs: not implemented: needs the candidate's taint path in the payload.

Arm on: `{'privacy': {'perturb': {'outline_neutral_blocks': True}}}`; arm off: `{'privacy': {'perturb': {'outline_neutral_blocks': False}}}`.
