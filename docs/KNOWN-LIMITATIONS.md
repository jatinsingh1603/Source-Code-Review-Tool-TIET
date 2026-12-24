# Known limitations

What reviews of the product found and what is still open, with the reason and, where there is one,
the way round it. Each section is one area; its date is that of the review, and an entry that was
checked again or decided later carries its own date. An entry is removed when it is fixed; the
changelog records the fix. The entries on model answers, sign-in and the server's routes were checked
again on 2026-12-24.

## Risk data accuracy (CWE, OWASP, compliance, CVSS), 2026-11-15

Checked: all entries of `data/cwe/catalogue.yaml` (names, abstraction, 2024 Top 25 ranks, OWASP
Top 10 2021 official or derived basis), `data/cwe/families.yaml`, `data/compliance/controls.yaml`,
and CVSS scoring against the Red Hat `cvss` library (all 2,592 CVSS v3.1 base vectors and 40,000
random CVSS v4.0 vectors with threat and environmental metrics: no difference).

Not fixed:

- **Remediation is per family for weaknesses without their own text (low).** The weaknesses that the
  rule packs and engines report most have their own `remediation`; every other published CWE gets
  its family's text, or, when it fits no family, a neutral text that says so. The placement of the
  hierarchy in families (`data/cwe/assignments.yaml`) is CodeKavach's interpretation.
- **CWE names and definitions follow release 4.15 (informational).** Release 5.1 shortened some
  names and deprecated CWE-377, CWE-391 and CWE-613 in favour of narrower entries. Those keep their
  4.15 meaning here; the weaknesses that 5.1 introduced are known.
- **Default CVSS vectors are per family, not per CWE (low).** Open redirect (CWE-601) shares the
  CSRF vector (v3.1 `UI:R/S:U/C:N/I:H/A:N`, 6.5) where `S:C/C:L/I:L` (6.1) is the usual scoring;
  LDAP and XPath injection share the SQL injection vector; CWE-208 (timing) shares the
  weak-cryptography vector. The vectors are labelled "derived"
  and the rate stage adjusts them with code evidence, but they are defaults, not NVD scores.
- **SEBI CSCRF, RBI and CERT-In rows are cited at category or section level (low).** The SEBI rows
  use function.category codes (ID.RA, PR.AA, PR.DS, PR.PS, DE.CM) and the RBI rows name Annex 1
  sections, as the titles say; they are not numbered requirements, and the SEBI category codes were
  not re-verified against the circular text in this audit. CERT-In is mapped only for the logging
  family (Directions of 28 April 2022, item iv, 180-day log retention); other families have no
  CERT-In row.
- **Several Top 25 and availability CWEs have no OWASP Top 10 2021 category (informational).**
  Memory-safety CWEs, CWE-400, CWE-770, CWE-1333, CWE-367 and CWE-252 are not in any category's
  list of mapped CWEs, so their findings show no OWASP category. This is correct, not a gap.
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
- **The MCP server governs its own answers only (medium, by design).** A coding assistant that can open the
  repository, or that can run `codekavach findings` in a shell, reads the findings and the code without
  the server, and nothing of that is recorded. At the tier `private`, names of the client's code
  stay in the text. Someone who deletes the record of answers together with its sealed end leaves
  nothing that shows there was one; a report or an attestation made earlier still states the count.
  Registered code is looked for in the files as they are now and in what the scan withheld. When a copy
  was registered after the scan and its file was changed since, the finding is still told; scan again.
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
  report. Where the key is not available, the check runs without it and says so.
- **A signature proves possession of a key, not honesty (low).** The integrity manifest and the
  attestation that the server hands out carry an Ed25519 signature, and `codekavach verify` checks
  it. A server without `reporting.integrity.signing_key_ref` signs with a key it made
  (`<data_dir>/report-signing.key`, mode 0600), so whoever can read the data directory can sign
  too; name a key from a secret store to separate the two. The reader must get the public key by
  another route than the report. Reports rendered on the command line are not signed until a key
  is configured, and the attestation inside a PDF is covered only through the manifest.
- **The server keeps the vault passphrase in a file next to the data (medium).** Without
  `CODEKAVACH_VAULT_PASSPHRASE` in the environment, the server writes a random passphrase to
  `<data_dir>/vault.passphrase` (mode 0600). A copy of the whole data directory therefore includes
  the key to every vault and ledger in it; encryption at rest then protects only a copy of a
  single scan's state directory. Set the variable from a secret store, or use the keyring or
  key-management source, for a real deployment.
- **Restoring an older copy of a vault file can repeat GCM nonces (low).** Record nonces are a
  per-vault prefix plus a counter stored in the vault header. The store refuses a counter lower
  than the number of records, but a whole-file rollback to an earlier snapshot is consistent, and
  later records then reuse counter values already used in the discarded copy under the same data
  key. It matters only to someone who holds both copies and can make the user write to the
  restored one.
- **An account that has not signed in since the upgrade keeps its cheaper password hash (low).**
  Passwords are stored with scrypt N=2^15, r=8, p=3, one of the settings the OWASP password storage
  guidance lists as equivalent. Earlier builds used N=2^14, p=1; such a hash is replaced when
  its owner signs in, because the password itself is not stored. Stored parameters are not capped
  when a hash is verified (the database is trusted). The passphrase of a vault and a ledger is
  stretched with N=2^15, r=8, p=1, a third of that cost: use a long random one, as the server does
  when it makes its own.
- **File modes are POSIX only (low).** Every file in the state directory (vault, ledger, payload,
  header, lock and index) and the server's `server.db` with its `-wal`
  and `-shm` files are 0600 in 0700 directories, and a test checks the state directory after a
  scan. Nothing checks modes or ACLs on Windows.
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

Not fixed:

- **No per-project access control (medium, by design).** A role is held in an organisation, and
  organisations are separated from each other (ADR-0014). Inside one organisation every member, a
  viewer included, reads every project, scan, finding (with its code excerpt), scan log and report.
- **Settings and the privacy policy are server-wide (by design).** Every organisation can read
  them; only the default organisation's administrators change them, and an organisation has no
  policy of its own on the server.
- **Login throttling can lock out a real user (medium).** Failed attempts are counted per client
  address and per user name (10 a minute by default); a successful login gives its attempt back. Ten
  wrong passwords for `admin` from anywhere block the real admin's login for up to a minute, and
  everybody behind one reverse proxy or NAT shares the address counter. There is no per-account
  back-off beyond that window and no second factor; sign-in through an identity provider can bring
  one.
- **The JSON body limit equals the upload limit (low).** Every route accepts a body of up to
  about 201 MiB (the upload limit plus 1 MiB), the unauthenticated login route included; field
  length limits are applied only after the body has been read into memory.
- **Bearer tokens in the query string (low).** `?access_token=` is accepted on GET for event
  streams and download links. It is redacted from the server's access log, but it stays in browser
  history and in the log of any proxy in front of the server.
- **No TLS in the server itself (low).** `codekavach serve` speaks plain HTTP and sends HSTS only
  when the request scheme is https; a deployment needs a TLS-terminating proxy.
- **The route list is public (low).** `/api/docs` and `/api/openapi.json` are readable without a
  token. The page uses the bundled Swagger UI under a Content-Security-Policy that allows this
  server only; it shows routes and schemas, never data.
- **One slow report at a time (low).** PDF, Word and the integrity manifest are rendered on demand,
  one after the other for the whole server, so that they never take more than one processor. The PDF
  of the sample project (63 findings, 141 pages) needs about half a minute on a laptop, and somebody
  who asks for another scan's PDF meanwhile waits for it; the dashboard says so. Any role with
  `report:read` (a viewer included) can queue one render per scan and format.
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
- **Denied requests grow the audit log without bound (informational).** Each 403 writes an audit
  event; a logged-in user can add rows as fast as they can send requests.
- **Unknown API paths answer without a request id (informational).** The JSON 404 for a route
  that does not exist has no `request_id` field, unlike every other error body.
