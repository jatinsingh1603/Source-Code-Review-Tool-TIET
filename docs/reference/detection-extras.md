# Optional detection layers

The native detectors (`secret.pattern`, `secret.assignment`, `secret.entropy`, `secret.composed`,
`secret.context`, `secret.fragment`, the personal-data formats and `term.domain`) run offline in every scan with no
extra dependency, and no setting turns one off. This page describes the layers on top of them:
detector plugins, a name recogniser and external secret scanners. Each only adds to what the
native detectors find.

| layer | turned on by | when it is missing |
|---|---|---|
| plugins of the `codekavach.detectors` entry-point group | installing one that `[plugins]` allows | a plugin that does not load is left out, logged and counted |
| name recogniser | `privacy.detect.ner = "on"` or `"required"` | see below |
| Gitleaks, detect-secrets | `privacy.detect.external = ["gitleaks", "detect-secrets"]` | see below |

`privacy/detect/build.py` builds the set of detectors, and nothing else in the product does. The
prepare stage redacts with it and hands the same objects to the egress guard, which searches every
finished request with them. The keys are restricted: a file inside a scanned repository cannot
change them unless you trust it.

## Secrets that no assignment names

`secret.assignment` finds `password = "..."`. `secret.context` finds the value where something else
names it:

| Where | Examples |
|---|---|
| configuration files | `ENV API_KEY=...` and `RUN tool --password=...` in a Dockerfile; `password: ...  # note` and `name: DB_PASSWORD` with `value: ...` in YAML; `<password>...</password>`; `db.password ...` in a properties file; the default of a Terraform variable |
| SQL | `IDENTIFIED BY '...'`, `PASSWORD '...'`, the password column of an `INSERT` |
| code | `environ["DB_PASSWORD"] = "..."`, `getenv("TOKEN", "...")`, `password == "..."`, `setPassword("...")` |
| words | `password: ...`, `?token=...` and `Bearer ...` in a comment or a text, and a random token there |

It hides values and reports no finding, because some of its guesses are wrong: on a million lines of
public Python, YAML and JSON it hid about 40 values that the other detectors leave, most of them
harmless. In a comment, a comparison or a list of arguments a value counts only when it holds a digit
or a sign that no word has. **What it cannot find**: a password that nothing names, such as
`connect("db", "root", "correcthorse")`. At L2 and above the words of every text are replaced; at L1
such a value is sent.

## When a layer is missing

- **Asked for** (`ner = "on"`, or an engine named in `external`): the scan goes on without it, prints
  `warning[detector_unavailable]`, and the attestation records why (`detector_ner`,
  `detector_gitleaks`).
- **Required** (`ner = "required"`, or `external_required = true`): nothing is sent. Every candidate
  that would have been sent ends with `privacy_detector_unavailable`, and the report keeps the
  findings of the deterministic engines.

`codekavach doctor --category privacy` compares the settings with what is installed before a scan.
Nothing is downloaded, in either case.

## Plugins

A plugin is any object with an `id`, a set of `kinds` and a `detect` method that returns
`TypedSpan`s (`privacy/detect/base.py`). It can add spans and cannot remove any. If `detect` raises,
the candidate is not sent. The guard runs a plugin over the whole request, the instructions of the
tool included; a plugin that reads prose statistically should declare `slice_only = True`, which
keeps it to the client's code.

## External secret engines

`codekavach.privacy.detect.secrets.adapters` runs two scanners as subprocesses and reads their
JSON: a Go regex-and-entropy scanner (Gitleaks) and a Python baseline scanner (detect-secrets).
They are installed by the client and are not imported or shipped (see the licence manifest below).

Each engine runs once per scan, before anything is prepared, over the files code may be sent from:
not over a file that `never_send` covers, nor over vendored, generated or minified ones. What it
found is kept in memory as text and searched for in every slice and in every finished request, so
it does not matter which lines a slice holds. A value of twelve characters or more is found
anywhere. A shorter one counts as a whole word, and a short word of letters only as the whole of a
string literal. When an engine names a line and not the value, what is quoted on that line is
taken, or the whole line. The attestation records how many values each engine added and how many of
its rules had no mapping, never a value.

An engine is third-party code running on a host that holds client source, so the invocation is
constrained, and a test asserts each point through a fake runner that captures the argument vector
and the environment:

| control | how |
|---|---|
| no repository access | the files to scan are copied into a private temporary tree (regular files only, no symlinks, a size cap), which is made read-only |
| no repository configuration | engine configuration files such as `.gitleaks.toml` and `.secrets.baseline` are not copied, so the engine reads none; inline suppression comments (`gitleaks:allow`, `pragma: allowlist secret`) are switched off |
| no live validation | detect-secrets runs with `--no-verify`; Gitleaks has no validation. Validation would send the candidate secret to its issuer |
| no network access requested | no proxy variable and no credential is passed, home and configuration directories are private, and the arguments name no remote resource |
| time and memory limits | 120 seconds of wall-clock time by default; `GOMEMLIMIT` for Go; an address-space limit on POSIX systems |
| output is data | JSON is parsed strictly; malformed output raises `AdapterError` and returns no partial list; error messages do not quote output |

Repository-supplied engine configuration is refused because it is attacker-controlled input to
the scanner: a configuration file in a scanned repository has led to remote code execution in a
linter (`docs/research/INSIGHTS.md` section 7), and a client's repository is not trusted to
configure a tool that runs on the scanner host.

The adapters are tested against **Gitleaks 8.30.1** and **detect-secrets 1.5.0**. The `secret-engines`
job of `.github/workflows/nightly.yml` (started by hand) installs both at the versions and digests pinned
in `tools/secret_engines`, refuses an archive whose SHA-256 differs before anything runs it, plants
synthetic credentials and asserts what each adapter reports. The same tests run anywhere the tools are
installed and are skipped elsewhere.

Blocking sockets at the operating-system level belongs to the sandbox the engine runs in, not to
the adapter. The adapter tests run with the test suite's network block active.

Each engine's rule identifier maps to a subtype of the closed vocabulary through an explicit
table. A rule that is not in the table maps to `generic_credential` at `LOW` confidence and is
counted in `EngineScan.unmapped`; it is not dropped and does not create a subtype. Findings from
an engine are `MEDIUM`, so on a conflict the native `HIGH` detectors win, and the union is done by
`resolve_overlaps`.

## Name recogniser

`codekavach.privacy.detect.pii.ner.NerDetector` reports `person_name`, `organisation`, `location`
and `nric_or_national_id` spans from a locally installed spaCy pipeline (`en_core_web_sm`), at
`MEDIUM` confidence. The extra is `pii` (`codekavach[pii]`); the model is installed separately and
must be on disk.

In source code the model reads string literals and comments only. A statistical model of English
calls many identifiers a person or an organisation, and a placeholder in the middle of a name is no
longer code. The recogniser does not take part in the guard's search, because the guard also reads
the instructions around the code. It matters most at L1, where comments and strings are sent as they
are written; at L2 and L3 they are blanked or replaced.

## Personal-data formats

`privacy.pii_locales` chooses the format sets. `intl` and `in` are on by default.

| locale | formats |
|---|---|
| `intl` | email, international phone, payment card (Luhn), IBAN (mod 97), IPv4, IPv6, MAC address, date of birth |
| `in` | Aadhaar number and virtual ID (Verhoeff), PAN, GSTIN (check character), IFSC, UPI ID, mobile number, voter ID, driving licence, vehicle registration (BH series included), ABHA number, UAN, TAN, CIN, bank account number, passport number |
| `us` | Social Security number |
| `uk` | National Insurance number, NHS number (mod 11) |
| `sg` | NRIC and FIN (check letter) |
| `au` | tax file number (mod 11) |
| `ca` | Social Insurance Number (Luhn) |
| `br` | CPF (two check digits) |
| `passport` | passport number alone |

A check digit that the issuer defines is always verified. A number with no check digit and no
distinct shape is taken only when a word on the same line names it (`accountNumber`, `UAN`,
`nhs no.`). The published source of each national format is in `privacy/detect/pii/national.py`.

## Business words

A scan hides two kinds of business vocabulary:

| | listed terms | mined words |
|---|---|---|
| source | `privacy.domain_terms` and `privacy.domain_terms_file` | the code itself, in every scan |
| matched | anywhere, inside longer words too | as a whole word of a name or a text |
| switched off by | an empty list | `privacy.domain_miner.apply = "off"` |

**Mining.** The score of a word starts with `log(repository_rate / baseline_rate)`: a word that is
rare in general code and frequent in the repository (`accrual`) scores high, a common word
(`value`) scores near zero. Words that occur often, in several files and beside other business words
come first, and the project's own name comes before all. Keywords, builtins, the words of public names that
stay in clear, strings on the line of a detected secret and terms already listed are left out. The
baseline is the table `privacy/detect/data/term_baseline.tsv`, generated by
`tools/gen_term_baseline.py` from the CPython standard library and 26 permissively licensed Python
libraries; its header names the versions. On the sample application, with no term listed, the business
words of its terms file are among the first fifty, except `settlement` and words that general code uses as
well (`payment`, `average`).

**`privacy.domain_miner.apply`** (restricted) says what a scan does with them:

- `redact` (the default): each is replaced by a `<TERM:domain:n>` placeholder, and the guard refuses a
  request that still holds one;
- `guard`: nothing is replaced, and the guard refuses a request that holds one;
- `off`: nothing is done.

At L2 and L3 names and strings are replaced as a whole anyway, so mining changes little there. At L1
it hides words that would have left as written. A word that the product's own
instructions to the model use too, such as `account` or `risk`, is hidden like any other: the guard does not
search the instructions, the header, the stub labels and the model's name for it. The words stay in memory. The attestation and the report hold their number
(`detector_mined_words`). [ADR-0026](../adr/0026-business-words-are-mined-and-hidden.md) gives the reasons.

**Making a list.** `codekavach privacy terms suggest [TARGET]` writes the mined words of a stored scan to a
file in the private state directory, with the score above each. The terminal shows a bounded sample and
the JSON output no word. Delete the words you do not want, then add the others to the file that
`privacy.domain_terms_file` names:

```text
codekavach privacy terms suggest . --accept .codekavach/suggestions/domain-terms-<scan>.txt
codekavach privacy terms suggest . --write-top 50
```

The second form adds the best fifty without a review. A line that is listed already is not added again,
and the other lines of the file stay as they are.

## Licence manifest

`privacy/detect/data/optional_engines.toml` declares, for every optional engine, library, model,
bundled data file and evaluation dataset, an SPDX identifier, a distribution mode (`bundled`,
`client-installed` or `evaluation-only`) and a hosted-use flag, following the standing policy in
`docs/research/INSIGHTS.md` section 6.2. A test checks that every adapter and the default model
have an entry and that a bundled item has a licence the project allows.

## Measuring the detectors

`tools/detector_eval.py` scores the detectors against labelled corpora; the measured values are in
`docs/research/DETECTOR_EVAL.md`.
