# ADR-0014: Server roles are held per organisation

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | server maintainers |
| Issue | #273 (E33-03), #290 |
| Affects | `codekavach.server` (authorisation, tenancy, audit log), hosted mode; invariants unchanged |

## Context and problem statement

A CodeKavach server holds several organisations (tenants). Projects, scans and findings were separated between them, but the routes that administer the server were not: `users:admin` and `settings:write` were checked against the role in the organisation a request named, and then acted on every account, the server settings and the server policy. A viewer who administered one organisation set the password of the server's administrator and replaced the privacy policy of every scan. Statistics, notifications, the audit log and other lists returned rows of every organisation. Whose data may an administrator of one organisation read and change, and who runs the server?

## Decision drivers

- Fail closed: a guessed identifier, a missing header or a forgotten check must not cross an organisation.
- One account has one password, so changing an account affects every organisation it belongs to.
- A privacy policy that a scan must obey is the operator's promise to every client.
- A route added later must not repeat the defect.

## Considered options

1. Keep global roles and forbid organisation administrators the administration routes. Rejected: an organisation could not manage its own people.
2. A separate platform-administrator flag on accounts. Rejected: a second role system beside the memberships, and the default organisation already is the operator's.
3. Roles held only through memberships, with the default organisation's administrators as server operators. Chosen.
4. The same as 3, with settings and a policy of its own for each organisation. Deferred: it needs a rule for combining an organisation's policy with the server's floor, and nothing in options 1 to 3 blocks it.

## Decision outcome

**A role exists only through a membership.** A request acts in the organisation that `X-CodeKavach-Tenant` names, or in the caller's own: the default organisation when they belong to it, else the one they joined first. Naming an organisation without belonging to it is refused, and an account without a membership acts nowhere. The account's own role column repeats the role in the default organisation and is never read for authorisation.

**A server operator is an administrator of the default organisation, acting there.** Only an operator changes what every organisation shares: settings and the server policy, creating organisations, the retention sweep (the audit log is one hash chain), the evaluation run, the server health report, projects that read a directory of the server, and issue synchronisation with the server's GitHub token. All of these ask for the permission `settings:write`, or are held to it, and an administrator of another organisation does not hold it.

**Settings and policy stay server-wide.** Everyone may read them, because they apply to everyone's scans; the references to provider keys are shown to operators only.

**An administrator changes roles in their organisation, and an account only when it is theirs alone.** Password, name, e-mail, active flag, tokens and deletion of an account that also belongs to another organisation need an operator. Bringing an existing account into an organisation needs an operator too, so that nobody can claim a stranger's account; an account of another organisation answers 404.

**Audit events belong to the organisation the request acted in.** An organisation reads its own events and whether the whole chain is intact, not how many events the others have.

**Older databases are adopted once.** An account without any membership keeps its role in the default organisation. An account that belonged to another organisation only no longer acts in the default one. If no active administrator would remain, the accounts that administered the server until then keep doing so.

### Consequences (positive, negative, neutral)

- Positive: one organisation's administrator cannot reach another organisation or the server.
- Negative: an administrator of an organisation cannot reset the password of a member shared with another one, and cannot change the privacy policy their scans obey.
- Neutral: user names are unique over the whole server, so creating one that is taken elsewhere answers 409.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/security/authz_matrix.yaml` lists every route with its permission and scope. `tests/security/test_server_authz.py` fails for a route that is not listed, compares each guard with the list, calls every route as every role and anonymously, and calls each organisation-scoped route as an administrator of another organisation against seeded rows. `tests/integration/server/test_server_organisations.py` holds the reproduction of the takeover and the adoption of older databases. On PostgreSQL the calls into another organisation were also refused with the application's own tenant conditions switched off (measured 2026-12-24), because row-level security then hides the rows; `tests/integration/server/test_server_postgres.py` checks those policies, on a machine that offers a server.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The decision governs who may read results and change settings; no invariant's mechanism is touched. The policy every scan obeys can now be changed by fewer people.

## Links

- [Hosted mode](../deployment/hosted-mode.md)
- [REST API](../reference/rest-api.md)
