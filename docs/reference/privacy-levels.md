# Privacy levels

The level decides what the prepare stage sends for one candidate and on which unit of code. The decision and its reasons are recorded in [ADR-0010](../adr/0010-privacy-level-semantics.md). The table below is generated from `LEVEL_PLANS` in `src/codekavach/privacy/levels.py`, and `tests/unit/privacy/test_levels.py` fails when the two differ.

Strictness order: L1 < L2 < L3 < L4 < L0. The default is L3. `privacy.level`, `privacy.min_level`, the provider tier floors and a project policy decide the level of each candidate; the strictest wins.

<!-- generated from LEVEL_PLANS: do not edit by hand -->
| Level | Unit | Redact | Pseudonymise | Comments retained | Minimise | Sends code | Description |
|---|---|---|---|---|---|---|---|
| L0 | none | no | no | no | no | no | Nothing leaves the machine; no payload is built. |
| L1 | file | yes | no | yes | no | yes | Typed placeholders for secrets, personal data and the business terms that are listed or recognised; whole files with every other name, term and comment as written. |
| L2 | file | yes | yes | no | no | yes | Placeholders plus pseudonymised identifiers, on every file of the candidate, whole. |
| L3 | slice | yes | yes | no | yes | yes | Placeholders plus pseudonyms on the minimal slice around the candidate. |
| L4 | none | no | no | no | no | no | Abstract facts from a closed vocabulary and one question; no code line. |
<!-- end of generated table -->

## Units

- **file** (L1, L2): every file the candidate touches, whole. A unit may use 4 times `privacy.slice.max_tokens`. A file over that budget, or with more lines than one payload may have (`llm.defence.max_payload_lines`), is not truncated: it falls back to the enclosing function, then the sink window, and the slice records `fallback_reason = "over_budget"`.
- **slice** (L3): the minimal slice of the M1 strategies (taint path, backward slice, enclosing function, sink window).
- **none** (L0, L4): no code is sent. At L0 the LLM review stage is dropped unless the provider's trust tier is `local`. At L4 the payload is a closed-vocabulary fact bundle and one question from a fixed set, reviewed by the `abstract_triage` task; see [privacy-level-l4.md](privacy-level-l4.md). A candidate whose facts cannot be proven closed fails with `privacy_validation_failed` and is never downgraded to L3. A never-send path records the block code `policy_never_send`; `level_unavailable` is kept for a level no pipeline delivers, and no level is in that state today.

At L2 and L3 the egress guard blocks any request that still contains an original identifier, literal or secret of four characters or more that the vault holds (invariant I6, enforced by `tests/privacy/test_i6_ledger.py`). At L1 original names and comments are sent by definition, except the business terms that are listed or [mined](detection-extras.md#business-words), which is why L1 is opt-in and limited by the provider tier floors. A secret is found by its form, by its name or by the words beside it ([detection](detection-extras.md#secrets-that-no-assignment-names)); one that nothing gives away is sent at L1 too.

## What a placeholder says

A detected value is replaced by `<KIND:label:number>`. The kind (`SECRET`, `PII`, `TERM`) is always sent, because it is evidence for hard-coded secrets and for exposed data. The label is the type of the value, and an exact type says more than that: `razorpay_key_secret` names a payment provider, `gstin` a country and `ifsc_code` a sector. `privacy.redact.label_detail` (restricted) decides how much is told:

| Value | Label sent |
|---|---|
| `auto` (default) | `coarse` for a provider of the `public` tier, `exact` for `private` and `local` |
| `exact` | the type the detector found |
| `coarse` | its class only; `bank-strict` sets this for every provider |

| Kind | Classes |
|---|---|
| `SECRET` | `key`, `token`, `password`, `connection`, `private_key` |
| `PII` | `contact`, `person`, `identifier`, `network`, `date` |
| `TERM` | `domain` |

The map from type to class is `COARSE_LABELS` in `src/codekavach/privacy/detect/vocabulary.py`. Values are numbered within the class, so two values never share a placeholder and one value keeps its own through a scan. The model no longer learns that a number is a card number or which service a key belongs to; the client still does: `privacy inspect`, the attestation, the report and the text of a finding show the exact type, which is kept with the scan on this machine. The egress guard refuses a request to such a provider that holds an exact label (block code `exact_label`), whatever the payload was prepared for. An answer in the response cache is reused only for the same detail.

**What it changes, measured.** On the KavachBank sample at L3 the keyword attacker that guesses the business sector finds no evidence word with either detail, so the setting makes no difference there: the labels in what it is sent (`generic_credential`, `email`, `credit_card`, `date_of_birth` and the like) hold none of the words it looks for. It would with `ifsc_code`, from which the same attacker guesses banking; from a class it guesses nothing (`tests/unit/eval/test_attackers.py`). Coarse labels are a precaution for code that holds such values, not a measured gain on the sample. `codekavach eval leakage --dataset DATASET --level L3` repeats the comparison: its table of variants has a row for `exact-labels` and one for `coarse-labels`.

The rule that raised a finding is named in the request only when its id is one of CodeKavach's own or a number that a public engine fixed; the id of a client's rule becomes `custom-rule`, and the id of a secret rule names the class.

The words behind a `TERM` placeholder are kept in the vault, so an explanation that mentions one is restored. The value of a secret or of personal data is not kept: the explanation says "the hardcoded AWS access key".

## Numbers in code

At L2 and L3 every numeric literal in code goes through the same rule as a number inside a SQL string. It is shown as written for one of three reasons:

- **Its value is public security evidence** ([ADR-0015](../adr/0015-public-security-values-in-payloads.md)): 0, 1, -1, 2, 10 and 100; a power of two up to 2**32 or one less than one (a size or a mask); a key or digest size; the iteration counts 1000, 10000, 100000, 310000 and 600000; 65537. A registered HTTP status code is kept where a code is used (`abort(403)`, `return 404`, `== 401`, `status >= 500`) and not elsewhere (`fee = 403`, `amount > 500`). The ports 3306, 5432, 6379, 8080, 8443, 9200 and 27017 are kept unless the name beside them says something else.
- **Its name says that it is a security setting**: a port, a key size, an iteration count, a timeout, a retry count, a file mode, an HTTP status, a bound in a comparison. A small index and an octal permission mode are kept too.
- **It is a whole number passed to a key derivation or key generation function**, such as `pbkdf2_hmac(..., 1200, 32)`.

Anything else becomes a stand-in with as many digits, all of them `1`, in the literal's own form: `if amount > 50000` is sent as `if param_1 > 11111`, `19.75` as `11.1`, `0x2A` as `0x11` and `5000UL` as `1111UL`. The comparison and the order of magnitude stay; the business figure does not, and the prompt tells the model how to read a stand-in. A finding that turns on an exact business threshold cannot be judged by the model at these levels; `privacy.literals.keep_numbers` adds a number to the list. Digits inside a string are left to the string shaper; digits inside an interpolation (`f"{50000}"`, `` `${50000}` ``) are code and follow this rule.

## Public security words in strings

A string literal is shown as written when the whole of it is public security vocabulary: a cipher transformation (`"AES/ECB/PKCS5Padding"`, `"aes-128-ecb"`), a digest or signature name, a JWT algorithm or option (`"none"`, `"verify_signature"`), a TLS version, a standard HTTP header name, a cookie attribute, or the unspecified or loopback address with or without a port (`"0.0.0.0:8080"`). The words and their sources are in `src/codekavach/privacy/pseudonymise/data/security_strings.toml`. A sentence that contains one of them is shaped like any other text. A text is also shown as written when it holds nothing but tags of the HTML standard without an attribute (`"<b>"`, `"</td></tr>"`), because it shows that the code builds a page.

The scheme of a URL is shown when it is a published one (`https`, `postgresql+psycopg2`, `php`, `file`); an application's own link scheme (`acmepay://`) names the application and takes a token.

## Text written another way

Client text does not always look like text. At L2 and L3 these are replaced too:

- a letter, a digit or a key byte written as an escape sequence (`"\u092e\u0930"`, `"\x6d\x61"`, `"\155"`) becomes the escape of `x` in the same form. Control characters, punctuation, spaces and direction marks stay (`"\n"`, `"\x00"`, `"\u202e"`), because they are what a reviewer looks for;
- a run of four or more digits in a regular expression becomes ones; repetition bounds stay (`{8,64}`). The structure of a pattern stays and its words of four or more letters are filled, in a pattern literal and in a string given to the pattern functions of each language;
- a string that names a member (`getattr(user, "loyalty_tier")`, `form["loyalty_tier"]` beside `user.loyalty_tier`) takes the token of that name, wherever the name is defined;
- a name between double underscores stays only when the language defines it (`__init__`, `__FILE__`); a header guard such as `__ACME_LEDGER_H__` is renamed;
- the key of a Go struct tag stays only when it belongs to the standard library or a widely used public package (`json`, `gorm`, `validate`).

A string of two or three characters is replaced like a longer one (`"fee"`, `"KYC"`, `"SB"` become `const` tokens), because such a word names a business on its own. It stays when it is a public word: a file mode (`"rb"`), a command (`"sh"`), an HTTP method, an SQL keyword, a file type or another entry of `src/codekavach/privacy/pseudonymise/data/short_strings.toml`, which gives the source of each group. Single characters (`'m'`), numbers of up to three digits in a string, and runs of up to three letters inside a regular expression are not replaced.

## Changes to the structure

Stand-ins hide names. The layout, the order of statements and the pattern of small helpers stay, and somebody who knows the code could recognise them. `[privacy.perturb]` changes such marks after the names were replaced. Every change is off by default, because its effect on recognition and on the review has not been measured.

| Setting | What it does | Languages |
|---|---|---|
| `normalise_layout` | Indents by depth with four spaces and removes trailing space | every language with a syntax tree |
| `reorder_independent_statements` | Swaps two neighbouring stores that do not depend on each other | Python, JavaScript, TypeScript, Java, C#, Go, C, C++ |
| `elide_dead_context` | Takes out a store that nothing in the payload reads | the same |
| `inline_neutral_helpers` | Replaces the one call of a small pure helper by its expression | Python, JavaScript, TypeScript, Java, C#, Go |
| `outline_neutral_blocks` | Moves a run of statements that nothing else depends on into a new helper | the same |

- The lines of the finding and of its taint path stay as they are, and every line keeps its number. Blank lines and the style of quotes are therefore kept.
- Nothing is changed where the meaning could change: in a loop or a handler of errors (helpers), below a preprocessor conditional, or where a declared type would convert a value.
- A payload in another language, a configuration file and SQL are sent without the change. The scan warns, and the attestation says how many payloads there were and in which languages.

## What is said about a function whose code is not sent

When the code shown calls a function that is not part of the payload, the payload holds its signature with stand-ins and one comment about what it does. The comment is made of a fixed list of words and of argument numbers, counted from 0:

- `returns_value`, `argument_1_flows_to_return`, `calls_sql_sink`, `may_raise`, `reads_stored_data` and the like come from the text of that function. The comment then ends with `derived_syntactic`.
- `argument_1_reaches_sql_sink` and `returns_outside_data` come from the data flow analysis, which also follows the calls the function makes. The comment then ends with `derived_taint`.

A function in a file that must not be sent is not mentioned at all. When the answer of the data flow analysis may rest on such a file, only what the text of the function itself shows is said.

## Roles behind a stand-in

With `privacy.pseudonym.role_hints` (restricted, off by default) a stand-in carries the part its name plays in the finding, as the local analysis found it: `var_3_tainted`. The prompt then says what the words mean. At L1 names are in clear and at L4 no name is shown, so there is nothing to mark.

| Word | Which name carries it |
|---|---|
| `tainted` | a variable in which untrusted input is stored, or that is handed on in the argument the data flow goes through |
| `sanitised` | a variable that holds the result of a sanitiser on the path |
| `sink_arg` | a variable in the argument of the sink |
| `cred` | the variable that holds a built-in password, key or credential the finding is about |
| `authz` | an access check of the project that CodeKavach has read and that turns a request away |

- The word comes from this list and from the result of the analysis, not from the name, so it holds no word of yours. It does tell the provider what the analysis concluded.
- A name whose part cannot be read exactly from the syntax tree has none, and neither has a variable that is tainted in one line and sanitised in another.
- The disclosure figures and the attestation say how many payloads showed a role.
- Whether roles help a review, and whether they make a name easier to guess, has not been measured. The `role-hints` ablation of the leakage evaluation compares a scan with and without them ([evaluation](../guide/evaluation.md)).

## Configuration files and SQL

A finding in a YAML, JSON, TOML, XML or properties file, a Dockerfile, a Terraform file or an SQL file is shown to the model as well. CodeKavach has no syntax tree for these files, so at L2 and L3 the rule is stricter than for code: a word stays only when it is on a list of public words, and every other word is replaced. The list (`src/codekavach/privacy/pseudonymise/data/structured_words.toml`) holds the keys and values of Kubernetes, Compose, GitHub Actions, Dockerfiles, Terraform, common frameworks and SQL, each group with its source. The reasons are in [ADR-0036](../adr/0036-configuration-files-are-sent-word-by-word.md).

```yaml
metadata:
  name: ledger-api          # is sent as   name: const_1
  labels: {team: payments}  # is sent as   labels: {key_1: const_2}
spec:
  hostNetwork: true         # stays
  containers:
    - image: registry.example/ledger:latest  # is sent as   image: registry.xxxxxxx/xxxxxx:latest
```

- A key, a section or a variable of yours becomes `key_4`, a table `tbl_2`, a column `col_7`. In the report they have their real names again.
- A comment is removed. Its line stays, so line numbers do not move.
- L1 sends such a file as written, with placeholders for secrets, personal data and listed terms. L4 sends nothing of it, because there are no abstract facts for it.
- `privacy.structured.enabled = false` keeps these files on the machine at every level. Their findings then carry the evidence of the engines only.

Not sent at any level: secret and dependency findings, also when they stand in such a file (`package.json`, a file of keys).

Not sent at any level: GraphQL schemas, logs, Markdown, shell scripts and HTML. A finding in one of them is reported with the reason `privacy_slice_language`.
