# ADR-0036: Configuration files and SQL are sent word by word

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | CodeKavach maintainers |
| Issue | #253 (E26-02) |
| Affects | `codekavach.privacy.slicing` (`forms`, `strategies/structured`), `codekavach.privacy.pseudonymise` (`structured`), `codekavach.privacy.egress.scanners`, `codekavach.privacy.restore`, `docs/ARCHITECTURE.md` section 6.2, invariant I6 |

## Context and problem statement

A finding in a manifest, a Dockerfile, a Terraform file or an SQL script was never shown to the model. The slicer cuts a syntax tree, and CodeKavach has none for these files. The findings were reported with the evidence of the engines and without a review, and the setting `privacy.structured.enabled` did nothing. On a public benchmark of 189 payloads that was the reason for 163 of the 185 that were held back.

The pseudonymiser of code decides by the role of a name in the tree. Without a tree it cannot. How can such a file be shown without a word of the client in it?

## Decision drivers

- A mistake in reading a format must not disclose anything.
- The evidence has to stay: `privileged: true`, `acl = "public-read"`, `curl | sh`, `SECURITY DEFINER`.
- A table must have one name in the schema and in the query that reads it.
- No parser of a file format that a scanned repository controls, beyond those in use.

## Considered options

1. Add a grammar for each format and rename by role, as in code. Rejected for now: eight grammars, and each unknown key would still need a decision about whether it is public.
2. Remove the words that look like the client's (declared terms, mined terms, names known from the code). Rejected: what no detector knows would leave, which is the weakness of L1.
3. Keep a word only when it is on a list of public words of these formats, and replace every other word. Chosen.

## Decision outcome

**The rule.** `pseudonymise/structured.py` reads the text as words, punctuation and white space. A word stays when it is in `data/structured_words.toml`, when it is public security vocabulary ([ADR-0015](0015-public-security-values-in-payloads.md)), or when it is a single character. Every other word is replaced, whatever the reading of the format said about it. The format only decides *how* it is replaced:

| What it is | Shown as |
|---|---|
| A key, a section, a variable, an XML element | `key_4`, the number `field_4` has in code |
| A table or a schema; a column; a function; another name in SQL | `tbl_2`; `col_7`; `fn_3`; `var_5`, as in SQL inside a string of the code |
| A value that is one word | `const_6`, so equal values stay equal |
| Any other word | a filler of the same length |
| A number | the rule for numbers in code, with the key as its name |
| An IPv4 address that is not `0.0.0.0` or loopback | its shape |
| A comment | nothing; its line stays, and so does the placeholder of a secret in it |

Lines, indentation and punctuation stay. A hyphenated word is public only as a whole (`read-only`): `user-service` is made of two public words and is a client's name.

**The list.** Each group names its source: the Kubernetes API, the Compose Specification, the Dockerfile reference, the Terraform provider schemas, GitHub Actions, Spring, Django, POSIX, the SQL standard and others. No entry is a word of a business.

**The check.** The finished text is read once more. A word that is neither public nor one of ours stops the candidate (I4). The survival check of the pseudonymiser and the egress guard follow, as for code.

**The slice.** Lines, because there is no tree. At L1 and L2 the whole file. At L3 a window around the finding, the lines it is nested in, the kind of the Kubernetes document or the section header, and the statement in SQL. A finding about something missing shows the whole block it is missing from. A Dockerfile is always taken whole. The token budget is the one of code.

**The levels.** L1 sends the redacted text as written, as it does for code. L4 sends nothing of these files: no fact is defined for them, and a made-up one would be worse than none. With `privacy.structured.enabled` off nothing is sent at any level.

**The findings.** A secret and a dependency finding have no payload, whatever file they stand in: the gate asks for the kind of the finding before it looks at the file.

**What stays out.** GraphQL, logs, Markdown, shell scripts and HTML. Their words are mostly prose or names, so what would be left says too little to judge a finding.

### Consequences (positive, negative, neutral)

- Positive: findings in configuration and SQL are reviewed, and an explanation can name the client's keys and tables again after the restore. `tbl_3` and `col_4` in an answer about code are restored too; they were left as they are before.
- Negative: more lines leave than before, for projects that have such findings. They count towards the exposure budgets.
- Negative: a listed word is visible also where the client uses it as a name. A label `app: worker` stays readable. The list holds no business word, and one public word does not say whose it is; two of them joined are replaced.
- Negative: an unknown public key is replaced, so the model sees `key_3` where a person would read the name of a rare option.
- Neutral: the version of the transformation changes, so cached answers about earlier payloads no longer apply.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `tests/unit/privacy/pseudonymise/test_structured.py`: each format, the list, the check, and a property that puts client words at random places between the syntax of all formats.
- `tests/privacy/test_structured_files.py`: a project with one file of each kind through the whole pipeline at L2 and L3, where no client word may be in a request, and at L4 and with the setting off, where there must be no request.
- `tests/unit/privacy/test_egress_scanners.py`: a public word of a format is allowed in a payload of such a file only, and any other original still blocks it.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I1 to I5 are unchanged. I6 is narrowed in one case. In a payload marked `structured`, a whole word on the public list is not compared with the originals in the vault: a parameter that the client's code calls `image` does not make the key `image` of a manifest a disclosure. The key would be there if the client had no such name. The word is still found inside any longer word, every other original still blocks the request, and payloads of code are searched as before.

## Links

- [ADR-0010](0010-privacy-level-semantics.md): what each privacy level sends
- [ADR-0015](0015-public-security-values-in-payloads.md): public security values
- [Privacy levels](../reference/privacy-levels.md)
