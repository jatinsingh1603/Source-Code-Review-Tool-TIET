# ADR-0043: One server serves one installation of its own GitHub App

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | CodeKavach maintainers |
| Issue | #276 |
| Affects | `integrations/github/app.py`, `server/github_app.py`, `docs/deployment/github-app.md` |

## Context and problem statement

A GitHub App has one private key, and that key opens every repository of every installation. The server behind it parses code that strangers may have written. Who registers the App, how many installations may one server serve, and where is the key while a scan runs?

## Decision drivers

- What is worth more than one client's code must not lie beside a parser that reads hostile input.
- A client runs the server; the project runs no service that holds anybody's code.
- An event must not start work for somebody the operator does not know.

## Considered options

1. One public App of the project, which clients install. The project would hold a key to every client's repositories, and its server would get their events.
2. One App for each deployment, for any number of installations, each mapped to an organisation of the server. A mistake in the map shows one client's code to another, and all of them share a key.
3. One private App for each deployment, for one installation. Chosen.

## Decision outcome

The operator registers a private App with a manifest that CodeKavach prints, and names its one installation. Events of any other installation are ignored after their signature is checked. Its scans belong to the `default` organisation, whose administrators run the server.

The App is a part of the process that serves the API and not of the server's state, so a scan in a worker or a child process cannot reach it. In queue mode the process that parses code never has the key; in the local mode it does, and the deployment page says so. The commit is fetched by the process that has the access, and the scan finds it in its workspace. Whoever wants the key out of the server altogether passes a signing function to `create_app`.

A scan uses no model unless the operator allows it, and never for a change from a fork, because a stranger would then decide what is sent and what it costs. `.github/codekavach.yml` is read from the default branch and may set four keys, which are judged as those of any untrusted project file.

### Consequences (positive, negative, neutral)

- Positive: the loss of one server opens the repositories of one client.
- Negative: an operator with several clients runs a server for each, and registers an App for each.
- Neutral: `app_max_concurrent_scans` and `schedule_cron` are settings of the server and so of the installation.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/server/test_github_app.py` follows an event to its check run over a real git server, looks for the key and the webhook secret in the environment, the state and the data directory, and checks the scope of every token. `tests/unit/integrations/github/test_events.py` covers other installations, and `test_repo_config.py` every kind of key that is refused.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The App starts ordinary scans; the egress guard, the ledger and the policy of the server apply to them. What it writes to GitHub passes the guard for secrets and listed terms, and a public repository gets nothing until the operator accepts it.

## Links

- [The GitHub App](../deployment/github-app.md)
- [ADR-0014](0014-server-roles-are-held-per-organisation.md): who administers what
- [ADR-0029](0029-a-change-cannot-silence-its-own-findings.md): what a change may not decide about itself
