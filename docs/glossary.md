# Glossary

The words this project uses with a fixed meaning. Each entry has a one-sentence definition and a
link to the page that explains it. When you add a term, link to it from at least one other page;
`tests/unit/docs/test_docs_tooling.py` checks that every entry is referenced.

### Aggregation budget

A limit on how much code from one project may be sent to a provider over a scan or an engagement,
enforced by the egress guard so that many small slices cannot add up to the whole program
([architecture, egress](ARCHITECTURE.md#6-privacy-layer)).

### Artefact key

The name under which a stage stores or reads an intermediate result in the run's artefact store;
a stage declares the keys it `requires` and `provides` ([pipeline reference](reference/pipeline.md)).

### Baseline

A recorded set of finding fingerprints from an earlier scan, so that a later scan reports only
what is new ([domain model](reference/domain-model.md)).

### Candidate

A suspected vulnerability produced by an engine or a rule, before any model has triaged it; it
becomes a finding when it is confirmed ([domain model](reference/domain-model.md)).

### Catalogue

A per-language, per-framework list of the sources, sinks and sanitisers that rules refer to by
name ([writing rules](developer/writing-rules.md)).

### Consent

The operator's recorded agreement to send material to a named provider at a given privacy level;
without it no request leaves the machine ([consent reference](reference/cli-consent.md)).

### Egress guard

The last check before a request leaves: it scans the final payload for residual secrets, vault
originals and domain terms, checks the host and the budgets, and fails closed
([Python API](reference/api/codekavach.privacy.egress.guard.md)).

### Egress ticket

The single-use permission the egress guard issues for one checked request; the transport refuses
to send without it (invariant I1, [ADR-0003](adr/0003-single-egress.md)).

### Engine adapter

The code that runs one external analysis engine as a subprocess and turns its output into
candidates ([engine adapters](process/engine-adapters.md)).

### Evidence

A piece of supporting material attached to a finding, such as a code region, a taint step or an
engine message ([domain model](reference/domain-model.md)).

### Failure policy

What the orchestrator does when a stage fails: stop the run, skip the stage, or continue without
its output ([pipeline reference](reference/pipeline.md)).

### Finding

A confirmed or triaged issue with location, severity, evidence, status and remediation, as it
appears in a report ([domain model](reference/domain-model.md)).

### Fingerprint

A stable hash of a finding's rule, location and normalised code that identifies the same issue
across scans and edits ([domain model](reference/domain-model.md)).

### Hash chain

The construction of the egress ledger in which every record includes the hash of the previous
one, so that a removed or altered record is detectable ([architecture](ARCHITECTURE.md)).

### Ledger

The append-only, hash-chained record of every request sent to a provider, which an auditor can
verify ([Python API](reference/api/codekavach.privacy.egress.ledger.md)).

### Line map

The table that maps line numbers in a sent slice back to lines of the original file, so that a
model's answer can be placed in the source ([domain model](reference/domain-model.md)).

### Never-send

A policy rule on a path that forbids sending anything derived from it, whatever the level
([privacy levels](reference/privacy-levels.md)).

### Privacy attestation

The statement, attached to a report, of what a scan sent, at which level, under which policy, and
whether the zero-leak check passed ([Python API](reference/api/codekavach.privacy.attestation.md)).

### Privacy level

One of L0 to L4, the setting that decides how much of the code, and in what form, may reach a
model ([privacy levels](reference/privacy-levels.md)).

### Pseudonym

The stand-in name that replaces an identifier, string or comment at L2 and above; the same
original gets the same pseudonym within a scan ([privacy levels](reference/privacy-levels.md)).

### Restore

The step that maps pseudonyms and placeholders in a model's answer back to the original names,
using the vault, on the client's machine ([architecture](ARCHITECTURE.md)).

### Rule pack

A versioned directory of native rules with a manifest and a licence, loaded by the rule engine
([writing rules](developer/writing-rules.md)).

### Run context

The object every stage receives for one run: scan root, settings, artefact store, consent and
cancellation ([Python API](reference/api/codekavach.core.pipeline.context.md)).

### Sanitised payload

The only type the model layer accepts: text that has passed redaction, pseudonymisation and the
guard for its level (invariant I2, [domain model](reference/domain-model.md)).

### Scan salt

A random per-scan value that seeds the pseudonym generator, so that the same input gives the same
pseudonyms within a scan and different ones across scans
([architecture](ARCHITECTURE.md#63-invariants-enforced-by-tests-and-import-contracts)).

### Slice

The minimal vulnerability-relevant part of the code sent for a candidate at L3, with the rest
replaced by stubs ([privacy levels](reference/privacy-levels.md)).

### Stage

One step of the scan pipeline with declared inputs, outputs and a failure policy
([writing a stage](reference/writing-a-stage.md)).

### Strictness order

The order `L1 < L2 < L3 < L4 < L0` used whenever "the stricter wins" decides between levels
([privacy levels](reference/privacy-levels.md)).

### Stub

A placeholder that stands in for code left out of a slice, such as a called function's signature
without its body ([architecture](ARCHITECTURE.md)).

### Suppression

A recorded decision that a finding is accepted or a false positive, with its reason, so that it
is not reported again ([domain model](reference/domain-model.md)).

### Taint path

The ordered steps by which untrusted data flows from a source to a sink in a finding
([domain model](reference/domain-model.md)).

### Trust tier

The class of a provider (for example `local` or a hosted service) that sets the minimum privacy
level allowed with it ([privacy levels](reference/privacy-levels.md)).

### Typed placeholder

A marker such as a secret or e-mail placeholder that replaces a redacted value and keeps its kind
visible to the model ([privacy levels](reference/privacy-levels.md)).

### Vault

The encrypted local store that maps every pseudonym and placeholder back to its original; it
never leaves the client's machine (invariant I3, [architecture](ARCHITECTURE.md)).

### Zero-leak check

The test, run on everything recorded in the ledger, that no original identifier, literal, secret
or listed domain term of four or more characters was sent verbatim
([about: known limits](about/known-limits.md)).
