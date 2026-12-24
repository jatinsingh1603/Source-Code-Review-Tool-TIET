# ADR-0026: Business words are mined from the code and hidden without being listed

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | Privacy layer owner |
| Issue | #253 |
| Affects | `codekavach.privacy.mined`, `codekavach.privacy.detect`, the prepare stage, the egress guard, `privacy.domain_miner`, `privacy terms suggest` |

## Context and problem statement

`privacy.domain_terms` hides the business words an operator lists. An operator who lists none had no protection for them at all: at L1 the words left in comments, strings and names, and the guard had no dictionary to check any request against. The miner could find such words, but it only wrote a list for review, and most people never ran it.

## Decision drivers

- Protection must not depend on a step the operator can forget.
- A wrong word must not stop reviews or make code unreadable.
- A list of mined words describes the client's business, so it must not end up in a log, a report or a file that may be committed.

## Considered options

1. Keep the miner as a suggestion and warn when no term is listed. Nothing changes for the operator who ignores the warning.
2. Mine in every scan and let the guard refuse a request that holds a mined word. At L1, where names and comments leave as written, nearly every request would be refused.
3. Mine in every scan, redact the words like listed terms, and let the guard check for them as well.

## Decision outcome

Option 3, as the default of `privacy.domain_miner.apply`: `redact`. `guard` is option 2, for a client who wants the check without a change to the payloads, and `off` is option 1. The setting is restricted, so a file in a scanned repository cannot switch it off.

1. The prepare stage mines after parsing. Names come from every file and strings from the files with a candidate.
2. A mined word matches only as a whole word of a name or a text. A listed term matches inside longer words too, because a person chose it.
3. Never mined: keywords and builtins, every word of a public name that stays in clear, strings on the line of a detected secret, runs of the alphabet, and terms already listed.
4. A word that CodeKavach itself writes into a request (`account` in the instructions, `payload` in the header, `budget` in the label of a stub) is hidden in the client's code like any other. The redactor leaves the header, the file labels and the labels of stubs alone, and the guard does not count a word inside them. It still counts the same word anywhere else, and a label that is as a whole the word.
5. The words live in memory only. The disclosure record, the attestation and the report hold their number.
6. `privacy terms suggest --accept FILE` and `--write-top N` add words to the file of `privacy.domain_terms_file`, for a list that a person has decided on.

### Consequences (positive, negative, neutral)

- Positive: a scan without a list hides the client's vocabulary, and the guard checks every request for it.
- Negative: at L1 a harmless word that is rare in general code (`greeting`) is hidden too, and the model reads a placeholder instead. At L2 and L3 names and strings are replaced anyway, so nothing more is lost.
- Negative: at L4 the payload is a list of facts from closed vocabularies, so a listed term that is one of those words (`guard`) says nothing about the client there and is not refused.
- Negative: counting finds single words that are frequent. A term that occurs once, or whose words are all ordinary (`fixed deposit` without `deposit`), is found only by a person.
- Neutral: the baseline of general code is Python code and its documentation, so a word that is usual only in other languages can be mined.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `tests/unit/privacy/test_mined.py`: the business words of the sample are among the fifty best, and no credential or public name is proposed.
- `tests/integration/privacy/test_optional_detectors.py`: a scan hides the mined words, the guard refuses them, the record holds only a number, and words that the tool uses too are hidden at L1 to L4 without stopping a review.
- The unit tests of `privacy.detect.build` cover the three values of the setting.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Strengthens the redaction of client vocabulary and invariant I4 (the guard has a dictionary in every scan). I3 is unchanged: the original of a mined term is kept in the vault like that of a listed one. I5 is unchanged: the words are a function of the code and the settings. No invariant is weakened.

## Links

- [Detection extras](../reference/detection-extras.md#business-words)
- Issue #253
