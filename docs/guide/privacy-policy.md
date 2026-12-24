# Privacy policy guide for auditors and CISOs

This page is for the person who approves CodeKavach for use on a regulated codebase, and for the auditor who later reads a report it produced. It explains what the privacy layer removes before anything leaves the machine, how a policy decides the level for each file, how to check that decision yourself, and what the layer cannot hide.

The sentence used throughout is deliberate: the layer removes named items, minimises the extent of what is sent, and measures the remainder. It does not keep a client's business logic inside the client environment, and no page of this project claims that it does.

## What each level removes

The vocabulary below is that of ISO/IEC 20889 (privacy enhancing data de-identification techniques). The levels are ordered from least to most strict as `L1 < L2 < L3 < L4 < L0`.

| Level | Technique | Removed | Still disclosed |
|-------|-----------|---------|-----------------|
| L0 | No disclosure | Everything: no payload is built for a remote provider | Nothing leaves; the model named in [`llm.local_provider`](providers.md#a-model-on-your-network-for-the-strictest-code) may still review it |
| L1 | Masking | Secrets, personal data and listed domain terms, replaced by typed placeholders such as `<SECRET_1>` | Identifiers, comments, string literals and the full enclosing function |
| L2 | L1 plus pseudonymisation | Client identifiers, replaced by consistent pseudonyms; the mapping stays in the local vault | Code structure, public API names, literal shapes, the enclosing function |
| L3 | L2 plus data minimisation | Everything outside the minimal slice around the candidate | The slice: its structure, public API names and the kind of sink |
| L4 | Generalisation to abstract facts | All code text | A closed vocabulary of facts: where untrusted data enters, the kind of sink, sanitisers and guards on the way, counts capped at 32 |

The level reference with the exact plan of each level is `docs/privacy/policy-levels-score.md`; L4 is described in `docs/reference/privacy-level-l4.md`.

## Two policy files, and which one wins

Two files can set levels, and they are written by different people.

- The **organisation policy** (`policy.toml`) is written by the security team and installed outside the repository, in a system location or at the path named by `CODEKAVACH_ORG_POLICY`. It sets floors that no user file, project file, profile, environment variable or flag can relax. The administrator guide is `docs/configuration/organisation-policy.md`; a worked example is `docs/examples/policy.bank-strict.toml`.
- The **project policy** (`codekavach.policy.toml`) lives in the repository and is written by the team that owns the code. It can only tighten: a level weaker than the organisation floor is refused with `[CK-POL-006]`, never clamped, and the run stops before anything is prepared.

Resolution is strictest-wins across every axis: the configured level, the provider's trust tier, path globs, data classifications, the language and the rule that raised the candidate. A path marked never-send overrides every level.

## A worked bank policy

The bank in this example uses the built-in `bank-strict` profile and its organisation policy, and sends to a model hosted in its own private tenancy. The user file names that provider:

<!-- user-file -->
```toml
[llm]
default_provider = "bank_llm"

[llm.providers.bank_llm]
kind = "mock"
trust_tier = "private"
```

The `mock` kind stands in for the real adapter so that every example on this page runs offline; with a real adapter only `kind`, `model` and the key reference change.

The payments team adds a project policy that marks its code as cardholder data, asks for abstract facts on every SQL injection candidate, and keeps the signing keys out entirely:

<!-- policy-file -->
```toml
policy_version = 1

[[path]]
pattern = "keys/**"
never_send = true

[[classification]]
tag = "pci"
patterns = ["src/payments/**"]
level = "L4"

[[rule]]
match = "CWE-89"
level = "L4"

[provider_tiers]
private = "L3"
```

A classification tag is operator-chosen vocabulary and is recorded in the ledger, so choose tags such as `pci` or `crown-jewel` and never a word that identifies the client or its products.

## Reading `privacy explain`

`codekavach privacy explain` answers "would this file be sent, and at what level" from configuration alone, before any scan. It runs inside the client environment and prints the client's own paths and patterns, so do not paste its output into a ticket system by habit.

The repository of the example holds `src/payments/ledger.py`, `src/web/views.py` and `keys/signing.py`. Every block below is run by `tests/unit/privacy/policy/test_privacy_policy_guide.py` and must print exactly what is shown.

A payments file is raised to L4 by its classification; the winner is marked `*`:

<!-- explain -->
```console
$ codekavach --profile bank-strict privacy explain src/payments/ledger.py
src/payments/ledger.py: effective level L4 (provider tier private)
decided by classification: pci
   base           L3         privacy.level and privacy.min_level
   provider_tier  L3         trust tier private
   provider_tier  L3         policy file
 * classification L4         pci
classifications: pci
policy hash bbb685a8450a327e  rule key classification:pci
```

An ordinary file stays at the base level:

<!-- explain -->
```console
$ codekavach --profile bank-strict privacy explain src/web/views.py
src/web/views.py: effective level L3 (provider tier private)
decided by base: privacy.level and privacy.min_level
 * base           L3         privacy.level and privacy.min_level
   provider_tier  L3         trust tier private
   provider_tier  L3         policy file
policy hash bbb685a8450a327e  rule key base:
```

The same file is raised when the candidate is a SQL injection; `--rule` takes a rule id or a CWE:

<!-- explain -->
```console
$ codekavach --profile bank-strict privacy explain src/web/views.py --rule CWE-89
src/web/views.py: effective level L4 (provider tier private)
decided by rule: CWE-89
   base           L3         privacy.level and privacy.min_level
   provider_tier  L3         trust tier private
   provider_tier  L3         policy file
 * rule           L4         CWE-89
policy hash bbb685a8450a327e  rule key rule:0
```

Key material is never sent. Both the organisation policy and the project policy name it; the first never-send contribution is marked as the winner, and the command exits 0 because the question was answered:

<!-- explain -->
```console
$ codekavach --profile bank-strict privacy explain keys/signing.py
keys/signing.py: effective level NEVER SENT (provider tier private)
decided by never_send: privacy.never_send
   base           L3         privacy.level and privacy.min_level
   provider_tier  L3         trust tier private
   provider_tier  L3         policy file
 * never_send     never_send privacy.never_send
   never_send     never_send keys/**
policy hash bbb685a8450a327e  rule key never_send:settings
```

The last line carries the two values that also reach the ledger. The policy hash is the content hash of the merged policy, so an auditor can check that one policy governed every entry of a run. The rule key names the winning axis and an index or tag; it never contains a path or a pattern. `--json` prints the same decision in the standard envelope, for a pipeline that asserts on it.

For a candidate of a stored scan, pass its id instead of a path. The level printed is the level of that candidate's ledger entry; `tests/integration/privacy/test_policy_scenarios.py` checks this for every scenario.

## Code and values that are kept back wherever they are

A never-send path protects a place. When somebody copies the pricing module into another folder, the copy has another path. Registering the content closes that gap:

<!-- protect -->
```console
$ codekavach privacy protect add src/pricing --label "pricing engine"
$ codekavach privacy protect add-values customer-numbers.txt --label "customer numbers"
$ codekavach privacy protect check
$ codekavach privacy protect list
```

**Code.** Each function is reduced to the kinds of its tokens: names, literals, comments, imports and layout do not count, the order of the operations does. A function anywhere in the project that shares at least 60 % of a registered function is treated like the original. This is also so for a copy that was renamed, reformatted or placed inside a longer function. The whole file with the copy is then never sent, which covers slices, the descriptions of called functions, code the model asks for, discovery and route tables. With `--as l4` abstract facts may be sent, and no code. The registered files themselves are protected by their path, too.

**Values.** `add-values` reads a file with one value per line (`-` reads standard input; a line that begins with `#` is a comment). The egress guard compares every finished request with them and blocks a request that holds one. Capital letters do not matter, and separators do not matter for a value that stands on its own: `ACME 0012345` is found in `acme-001-2345`. A value needs at least six letters and digits.

**What is stored.** `protected.json` in the state directory, readable by you only, holds keyed hashes, counts, the action and your label. It holds no code, value or path. The key is derived from the vault, so the file is of no use without it. Somebody with both can test guesses; a short number can be found that way.

**When something is wrong, nothing is sent.** A store that is damaged, was edited, belongs to another vault or was left behind in another state directory stops every request of the scan, with the reason `privacy_protected_unknown`. The findings of the rules are still reported. The provider is never told that something was kept back.

**Configuration files and SQL.** A script inside a manifest or a function inside an SQL file cannot be compared. While code is registered, no finding in a file of these kinds is sent; the rules still report it. Registering values only does not have this effect.

**What is not recognised.** A function under 60 tokens (roughly five to eight lines), code outside functions under 150 tokens, a file in a language without a grammar, and an algorithm that was written anew. Functions that the project's third-party files have too are left out when you register. Two functions of your own that do the same thing step by step count as copies, although nobody copied them. `privacy protect check` lists every file that would be kept back and why, before you scan. `privacy protect remove ID` ends a registration.

On the server, an auditor or administrator does the same for a project under **Settings, Privacy policy**, or with the [REST API](../reference/rest-api.md#protected-content-of-a-project). The server keeps the hashes in its database under the organisation's data key, because every scan there has a vault of its own.

## Reading the attestation

The report's privacy attestation states what left the machine, as recorded in the ledger:

- the level of each request and the number of candidates per level;
- the policy hash, which is a single value when one policy governed the whole run;
- the number of candidates withheld because their path is never sent, as a count and not as a list;
- the number of candidates kept back because they hold registered content;
- the number of candidates that only the model on your own network was shown, and per provider the requests, with whether they stayed or were sent outside. The share of the repository disclosed and the privacy score count what may leave only;
- whether any payload kept comments and literals (only possible at L1);
- the number and kind of placeholders, the tokens sent and the ledger head hash;
- the result of the zero-leak check, which searches every stored payload for the listed terms;
- the privacy score, with each component labelled measured, indicative or not computed.

`codekavach privacy score` prints the score with its components. `codekavach privacy ledger verify` recomputes every entry hash of the chain. A figure in the attestation is a measurement of this run, not a guarantee about the next one.

## What the layer cannot hide

Even at L4, some things are visible to the provider:

- the algorithmic structure of whatever is sent, at every level below L4;
- the technology stack, through public library and API names that are kept so the model can name a sink;
- that a vulnerability class is suspected at a kind of sink;
- the timing and volume of requests, which reveal the size and shape of the scan;
- anything in a file that nobody marked sensitive, at the level that file resolved to.

The research notes behind this list are in `docs/research/INSIGHTS.md`, section 4.4.

## What the client keeps

The privacy layer does not take over the client's own duties:

- deciding which data classifications apply and tagging them in the policy;
- reviewing the organisation policy when the codebase or the provider changes;
- keeping the vault passphrase and the ledger under the same retention rules as other audit evidence;
- reporting the use of an external model to its regulator where a rule requires it;
- reading the attestation of each report before forwarding it.
