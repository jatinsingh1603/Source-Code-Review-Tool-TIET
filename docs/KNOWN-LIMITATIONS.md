# Known limitations

What reviews of the product found and what is still open, with the reason and, where there is one,
the way round it. Each section is one area; its date is that of the review, and an entry that was
checked again or decided later carries its own date. An entry is removed when it is fixed; the
changelog records the fix. The entries on model answers, sign-in and the server's routes were checked
again on 2026-12-24.

## Risk data accuracy (CWE, OWASP, compliance, CVSS), 2026-11-15

Checked: all entries of `data/cwe/catalogue.yaml` (names, abstraction, Top 25 ranks, OWASP
Top 10 official or derived basis), `data/cwe/families.yaml`, `data/compliance/controls.yaml`,
and CVSS scoring against the Red Hat `cvss` library (all 2,592 CVSS v3.1 base vectors and 40,000
random CVSS v4.0 vectors with threat and environmental metrics: no difference).

Not fixed:

- **Remediation is per family for weaknesses without their own text (low).** The weaknesses that the
  rule packs and engines report most have their own `remediation`; every other published CWE gets
  its family's text, or, when it fits no family, a neutral text that says so. The placement of the
  hierarchy in families (`data/cwe/assignments.yaml`) is CodeKavach's interpretation.
- **A broad CWE from a scanner stays when nothing narrower follows (low, 2026-12-24).** MITRE
  discourages entries such as CWE-284 or CWE-119 for naming a weakness. One is replaced only where
  the published data leaves a single answer; otherwise the finding keeps it and the report lists the
  entries MITRE suggests, for the reviewer to choose from.
- **Default CVSS vectors are defaults (low).** They describe a typical instance of a weakness family,
  or of one weakness where its family does not fit (`cvss_reason` in `data/cwe/catalogue.yaml`). They
  are labelled "derived" and the rate stage adjusts them with code evidence, but they are not NVD
  scores: the review of a finding decides.
- **SEBI CSCRF, RBI and CERT-In rows are cited at category or section level (low).** The SEBI rows
  use function.category codes (ID.RA, PR.AA, PR.DS, PR.PS, DE.CM) and the RBI rows name Annex 1
  sections, as the titles say; they are not numbered requirements, and the SEBI category codes were
  not re-verified against the circular text in this audit. CERT-In is mapped only for the logging
  family (Directions of 28 April 2022, item iv, 180-day log retention); other families have no
  CERT-In row.
- **Several Top 25 and availability CWEs have no OWASP Top 10 category (informational).**
  Memory-safety CWEs such as CWE-787, and CWE-400, CWE-770, CWE-1333 and CWE-367, are in no
  category's list of mapped CWEs in either edition, so their findings show no OWASP category unless
  CodeKavach's own reading supplies one, marked as derived. This is correct, not a gap.
- **The CVSS parser is strict (informational).** It accepts only `CVSS:3.1/` and `CVSS:4.0/`
  prefixes; a lower-case prefix or v4.0 metrics out of the specification order are rejected rather
  than normalised. A 3.0 vector is accepted from an advisory of a dependency, and nowhere else. v3.1
  temporal metrics are accepted and ignored: the score shown is the base score.

## Prompt injection and the model boundary, 2026-11-15

Checked: adversarial model answers and adversarial code comments through the real validation
path (`codekavach.llm.defence`, `Reviewer` with scripted sessions, `RestoreEngine`), and the text
that reaches the dashboard, the HTML, Markdown, CSV and XLSX reports and GitHub issues. The
dashboard renders model text as plain text, the HTML report autoescapes it, the Markdown report
and the GitHub issue body escape Markdown and HTML, and spreadsheet cells pass the formula guard;
no markup injection was found in those renderers. Fixed in this audit: nested markup surviving
the scrub, unscrubbed explain and remediate answers, a disguised canary passing the canary check,
the word "data" before a colon being deleted from model text, and a deeply nested answer
raising an internal error.

Fixed since (2026-12-24): no HTML element is left in model prose, whether or not it is on a list of
dangerous ones or was ever closed, and example code loses the elements and attributes that run or
load something; a language name before a colon ("In JavaScript: use ...") is kept while disguised
script links are removed; an invisible character inside a stand-in no longer hides it from
restoration or from the leftover check; and a stand-in inside a web address is shown as `[name]`
instead of the client's real name, so an address somebody opens cannot carry that name away.

Not fixed:

- **Steering text that the filter does not recognise can still lower a finding's rank (medium).** A
  code comment that persuades the model to answer "not vulnerable" cannot remove the finding or change
  its status or severity (unless the policy opts in to `model_downgrade`). When steering text or
  hidden characters are found in what was sent, a "not vulnerable" is set aside: the finding keeps
  its rank, is shown as undecided, and the dashboard and every report say "Possible prompt
  injection". When the text is not recognised, the answer counts as any other: it lowers the finding's
  confidence by at most one band, and a dismissal that cites no line changes nothing on a finding the
  engine rated high confidence. An answer that confirms the finding is kept, with the same warning.
- **The input filter is a pattern list and can be evaded (medium, by design).** `scan` and
  `neutralise` match English phrases, also when their letters are spaced out or replaced by letters of
  another alphabet that look the same. They do not flag other languages, base64, a paraphrase or an
  instruction split over several lines. The code documents this as a mitigation, not immunity; the
  structural defences (one candidate per request, no tools, schema-bound output, findings
  kept whatever the model says) do not depend on it.
- **A hook check sees what the deterministic engines see (medium, by design).** `codekavach hook check`
  asks no model, so "nothing new" means that no engine reports something new. It compares the files on
  disk with the last commit, not the staged version, and an assistant can skip or edit the hook that
  calls it. The gate of a pull request stays the one that counts.
- **The MCP server governs its own answers only (medium, by design).** A coding assistant that can open the
  repository, or that can run `codekavach findings` in a shell, reads the findings and the code without
  the server, and nothing of that is recorded. At the tier `private`, names of the client's code
  stay in the text. Someone who deletes the record of answers together with its sealed end leaves
  nothing that shows there was one; a report or an attestation made earlier still states the count.
  Registered code is looked for in the files as they are now and in what the scan withheld. When a copy
  was registered after the scan and its file was changed since, the finding is still told; scan again.
  An assistant that guesses the name of a directory can ask about that directory alone, and so learn
  which findings lie in it, restricted ones included (their id and severity, no more).
- **Ordinary Markdown links and web addresses in model text are kept (low).** They hold no client
  name, but the address itself was chosen by the model. No renderer turns one into a link (plain
  text, autoescape, escaped Markdown), so it takes a reader copying it by hand.
- **The context loop lets the model choose which extra code is sent (informational).** A verdict
  with `needs_context` can name up to three pseudonyms per round, two rounds per candidate, and
  the resolver fetches those symbols' code. It is sanitised, guard-scanned, recorded in the ledger
  and counted against the budget like any payload, but a steered model decides which symbols.

## Cryptography and tamper evidence (vault, egress ledger, attestation, reports), 2026-11-15

Checked on a scratch state directory: the vault envelope (AES-256-GCM, counter nonces, scrypt
header record), the ledger chain and payload store under seven kinds of tampering, file modes,
the attestation digest, the report manifest, password and token storage, and where random values
come from (all from `secrets` or `os.urandom`; no `random` module in a security role).

Fixed in this audit: `privacy ledger verify` warns (`payload_orphaned`) when stored payloads are
named by no entry, and `privacy ledger verify --expect-head HASH` fails when the chain no longer
contains an entry with that hash.

Fixed since (2026-12-24): the attestation, the report, the dashboard and `privacy ledger verify`
compare the ledger with the scan's own stored records. A chain that was deleted, or cut below the
number of requests or response tokens the scan counted, is reported as broken, and a ledger with no
entry at all is reported as not checked and given no privacy score. The end of the chain is sealed
with the ledger's key, and a scan's stored summary holds the hash of its last entry.

Not fixed:

- **The seal of the ledger does not stop everyone (medium).** An encrypted ledger records after
  every append how far its chain goes, under an HMAC whose key comes from the ledger's data key
  (`ledger/head.json`). Entries cut off the end, a deleted chain, a chain rewritten with fresh
  hashes and a removed seal are found, and nothing is appended to such a ledger. Three cases pass
  the check. A ledger that is not encrypted has no key and no seal. A ledger from an earlier
  release has none until its next append, and its older entries were then checked only against each
  other; every verification says so ("no keyed check", "from entry N on"). An older copy of the
  whole state directory, and anything written by somebody who holds the ledger's key, is
  consistent. The last is found by an entry hash kept elsewhere: the server compares with the
  entry its database recorded when the scan finished, and `--expect-head` compares with one from a
  report. Where the key is not available, the check runs without it and says so. One entry behind
  the sealed end is accepted, because an interrupted append leaves one, and the next append seals
  it. Until then every check says that the last entry is not sealed, and somebody without the key
  could have written it. The same holds for the records of cloud sign-ins and of answers to assistants.
- **A signature proves possession of a key, not honesty (low).** The integrity manifest and the
  attestation that the server hands out carry an Ed25519 signature, and `codekavach verify` checks
  it. A server without `reporting.integrity.signing_key_ref` signs with a key it made
  (`<data_dir>/report-signing.key`, mode 0600), so whoever can read the data directory can sign
  too; name a key from a secret store to separate the two. The reader must get the public key by
  another route than the report. Reports rendered on the command line are not signed until a key
  is configured, and the attestation inside a PDF is covered only through the manifest.
- **A server that is given no keys keeps its own next to the data (medium, by default).** It writes
  `vault.passphrase` and `server.key` (mode 0600) into the data directory, so that it starts without
  preparation. A copy of the whole directory then opens every vault, ledger and saved provider key in
  it. The server warns at each start and under Admin, System; the
  [deployment guide](guide/deploy.md#keep-the-keys-away-from-the-data) says how to keep both
  elsewhere and how to have the server refuse to start otherwise.
- **The server key cannot be replaced (low).** The data key of each organisation is sealed under it.
  A server that starts with another server key opens none of the provider keys and none of the
  registered content that were stored before, and there is no command that seals them again. Keep the
  key; after a leak, replace the provider keys at the providers.
- **An account that has not signed in since the upgrade keeps its cheaper password hash (low).**
  Passwords are stored with scrypt N=2^15, r=8, p=3, one of the settings the OWASP password storage
  guidance lists as equivalent. Earlier builds used N=2^14, p=1; such a hash is replaced when
  its owner signs in, because the password itself is not stored. The passphrase of a vault and a ledger is
  stretched with N=2^15, r=8, p=1, a third of that cost: use a long random one, as the server does
  when it makes its own.
- **File modes are POSIX only (low).** Every file in the state directory (vault, ledger, payload,
  header, lock and index) and the server's `server.db` with its `-wal` and `-shm` files are 0600 in
  0700 directories, and a test checks the state directory after a scan. On Windows a new directory
  has the access list of the folder above it. `codekavach doctor` (`storage:access`) warns when that
  lets another account in and names the command that closes it; CodeKavach does not change the list
  itself, and the check was tested with recorded access lists, not on Windows.
- **Ledger metadata is not encrypted (informational).** `encrypt_at_rest` seals payload bodies.
  `chain.ndjson` (provider, model, task, level, token counts, hashes, scan and candidate ids) and
  the index are plain text by design, so the chain can be verified without a key.
- **Session and API tokens are stored as unsalted SHA-256 (informational).** The tokens are
  256-bit random values, looked up by hash, so no salt or slow hash is needed; it is noted because
  the question is asked.

## Server attack surface (REST API as admin, auditor, developer, viewer, anonymous), 2026-11-15

Checked against a running `codekavach serve`: every route of `/api/docs` with each role and with no
token; extra fields in request bodies (mass assignment); session and personal-token revocation on
logout, password change, role change, deactivation and deletion; archive uploads (path traversal,
absolute and drive paths, symlinks, device files, a 300 MiB decompression bomb, hostile file
names); git intake (scheme, credentials, host allow-list, loopback and IPv6 literals, option-like
refs); report and attestation format parameters; pagination bounds; error bodies; response headers.
The role matrix, the upload checks and the revocation paths held. Fixed in this pass: chunked
request bodies now count against the body limit, a deeply nested policy no longer answers 500,
user names are unique whatever their case, and a git ref or URL that cannot be cloned safely is
refused when the project is saved.

Fixed since (2026-12-24): wrong passwords typed elsewhere no longer lock out an address the account
has signed in from, and each further guess doubles the wait; a body over 1 MiB is refused outside the
two upload routes, which take a file from signed-in callers only; a token in the address is not
accepted; the API schema needs a sign-in; one person can have four report renders under way; repeated
refusals are counted in the audit log instead of listed; the 404 of an unknown path has a request id;
a project can be restricted to its members.

Not fixed:

- **A project is open to its organisation unless it is restricted (by design).** Every member, a
  viewer included, then reads its scans, findings (with their code excerpts), logs and reports. An
  administrator restricts a project to its members on its page; administrators and auditors see it
  all the same, and a role is the same in every project (ADR-0042).
- **Settings and the privacy policy are server-wide (by design).** Every organisation can read
  them; only the default organisation's administrators change them, and an organisation has no
  policy of its own on the server.
- **Many machines together can keep a new address out (low).** An account takes 50 wrong passwords a
  minute from everywhere (`auth/throttle.py`). While more machines than that keep guessing, its owner
  can sign in only from an address that signed in before; the server forgets those when it restarts.
  People behind one address, or in one IPv6 /64 network, share its 30 wrong guesses a minute. A
  server behind a reverse proxy sees one address for everybody unless
  `CODEKAVACH_SERVER_TRUSTED_PROXIES` names the proxy.
- **No second factor of its own (medium).** Sign-in through an identity provider can bring one.
- **No TLS in the server itself (low).** `codekavach serve` speaks plain HTTP and sends HSTS only
  when the request scheme is https; a deployment needs a TLS-terminating proxy.
- **One slow report at a time (low).** PDF, Word and the integrity manifest are rendered on demand,
  one after the other for the whole server, so that they never take more than one processor. The PDF
  of the sample project (63 findings, 141 pages) needs about half a minute on a laptop, and somebody
  who asks for another scan's PDF meanwhile waits for it; the dashboard says so. One person can have
  four renders under way.
- **The PDF of a very large report takes minutes (low).** The PDF engine lays out about two pages
  per finding at a constant speed. 500 findings took 405 s of processor time on a busy laptop, about
  1,000 pages, against a budget of 25 s (`tests/perf/test_report_budget.py`), so that budget is not
  met. The HTML report holds the same findings and took 1.7 s on the same machine.
- **A viewer can read the privacy attestation but not the ledger (informational).** The
  attestation download needs `report:read`, the ledger pages need `privacy:read_ledger`; the
  attestation is the summary the report also prints.
- **Viewers see provider configuration (informational).** `GET /providers` and `GET /settings`
  show every role the provider endpoints, and `GET /providers` whether each provider has a key and
  the documented variable it would come from. Where the operator keeps a key of their own choosing
  is shown to a server operator only. No key value is returned.
- **Not every denied request has a row of its own (informational).** Within a minute the audit log
  lists each kind of refusal of a caller once, twenty kinds at most, and then says how many more
  there were. The count is lost if the process is killed before the minute is over.

## Gate rules and team decisions, 2026-12-24

- A decision that names a function as a sanitiser or a guard is taken at its word: nothing checks
  that the function does what the approver believes. It lowers the finding by one step and stays
  visible in every report, so a wrong one hides nothing.
- Such a decision works on data flows and routes that the taint and access-control analyses follow.
  A finding of another analyser about the same line keeps its mode.
- A decision has no effect in the scan of a change that touches the file of the function, also when
  the function itself did not change.
- The command line reads exported decisions from a file. A decision that was withdrawn on the server
  counts there until the file is exported again, at the latest until its last day.
