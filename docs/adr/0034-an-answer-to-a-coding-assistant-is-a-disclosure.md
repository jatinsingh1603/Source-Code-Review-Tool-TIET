# ADR-0034: An answer to a coding assistant is a disclosure

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | integrations maintainers |
| Issue | #290 |
| Affects | `codekavach.integrations.mcp`, `codekavach.privacy.assistant_view` (new), `codekavach.privacy.egress.assistant_answers` (new), `codekavach.cli.findings`; `integrations.mcp` settings; I1, I3 and I4 extended to this exit |

## Context and problem statement

The egress guard and the ledger cover what CodeKavach sends to a model provider. The MCP server is another way out: a coding assistant starts it, reads its answers and may send them to a model of its own, at a provider CodeKavach knows nothing about. The stored findings it answered from hold real file names, names of the code that restoration put back, prose a model wrote about that code, and the text of the client's own rules. None of it was recorded. How much may an assistant read, and how does a client prove what it read?

## Decision drivers

- What a payload may not hold must not leave by another door.
- An assistant is still of use when it knows which weakness is on which line.
- A client can show an auditor what was told, as with payloads.

## Considered options

1. Keep the full answer and warn. Rejected: a warning in a tool description binds nobody.
2. Send answers through the egress guard and the ledger as payloads. Rejected: the guard checks a request CodeKavach makes, and an auditor would read answers as requests to the provider.
3. Give answers a tier, apply the policy to them, and record them on their own. Chosen.

## Decision outcome

**Tiers.** `integrations.mcp.assistant_tier` says where the assistant's model runs. `public`, the default, gives identifiers and closed vocabulary: id, severity, status, weakness class, engine, lines, the text of a rule that ships with CodeKavach, a token for the file and the command that shows the rest to the person. An engine or a stage of a plugin, and the tool behind an imported SARIF file, is named by the client, so `public` says `other`, `a stage` or `external-sarif`. `private` adds the title, the description and the advice after the detectors replaced secrets, personal data and listed domain terms. `local` gives the finding as it is stored, without the vault. `share_paths` and `share_code` add file names and evidence lines; code is refused at `public`. These settings replace the environment variable `CODEKAVACH_MCP_INCLUDE_CODE`.

**Policy.** A finding in a file that is never sent gives its id and its severity at every tier. So does one in a file at L0, except at `local`. A finding whose file is not known counts as withheld. Code registered with `privacy protect` ([ADR-0035](0035-registered-content-is-kept-back-wherever-it-is.md)) is withheld with its copies, also when the file is gone since the scan, and so is a finding whose answer would hold a registered value. A finding in a file at L4 is told as at `public`, without its file name, except at `local`. A register that cannot be read stops every answer.

**One way.** `codekavach findings --audience assistant` makes the answer. The server passes it on unchanged, and an error as its code only. The server starts and answers only with `integrations.mcp.enabled = true`. An assistant may ask for a scan at a stricter level than the configured one, and for the configured provider only.

**Record.** Each answer has an entry in `ledger/answers.ndjson` before it is given: tool, tier, finding ids, size and SHA-256, never its text. The entries are chained and their end is sealed with a key derived from the ledger's. An answer that cannot be recorded is not given. `privacy ledger show` and `verify`, the reports and the attestation print the answers on a line of their own.

### Consequences (positive, negative, neutral)

- Positive: the default answer names nothing of the client, and every answer can be proved.
- Negative: an assistant at `public` cannot explain a finding in the words of the code; the person runs `codekavach findings show ID`.
- Negative: the ledger's key must be available to the server, or it gives no answer.
- Neutral: an assistant that can read the repository, or run commands itself, can still do so. The server governs its own answers only.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/privacy/test_mcp_exit.py` stores a scan that is full of canaries and asks the server through its protocol at all tiers. It also holds the policy, the record, the refusal without one and the limits of `scan`. The import contracts keep the vault out of `codekavach.integrations`.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I1, I3 and I4 are strengthened: an exit that was outside the ledger is recorded, keeps to the policy and fails closed. I2, I5 and I6 are unchanged.

## Links

- [ADR-0003](0003-single-egress.md): one way to a provider
- [ADR-0010](0010-privacy-level-semantics.md): what each privacy level sends
