# ADR-0042: A project can be restricted to its members

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-24 |
| Deciders | server maintainers |
| Issue | #290 |
| Affects | `codekavach.server.db.tenancy`, `codekavach.server.routers.project_access`, tables `projects` and `project_members`; invariants unchanged |

## Context and problem statement

Organisations are separated from each other (ADR-0014). Inside one, every member, a viewer included, read every project with its code excerpts, logs and reports. An organisation that reviews the code of several clients needs a wall between their teams.

## Considered options

1. One organisation per client. It works today, but accounts, provider keys and settings are then kept once per client.
2. A role per project. Rejected: a second set of roles beside the first makes it hard to say what somebody may do.
3. A project is open or restricted, and a restricted one has members. Chosen.

## Decision outcome

**Who sees it.** The members of a restricted project, and the administrators and auditors of its organisation. To anybody else it does not exist: every route answers 404, and lists, figures, trends and searches leave its rows out. Auditors keep their view because an audit that somebody can hide from is none.

**What a member may do.** What the role allows, as in any project. Being a member adds no permission.

**Who decides.** Administrators of the organisation (`users:admin`). Somebody who creates a project may create it restricted and is its first member. A developer cannot restrict an existing project, which would take it from colleagues.

**Where it is enforced.** In `visible` and `where_visible`, the two functions that already separate organisations. The authorisation matrix calls every route about a project as a colleague who is no member.

### Consequences (positive, negative, neutral)

- Positive: a route that uses the two functions, as each must, follows both rules.
- Neutral: projects are open unless somebody restricts them, so an upgrade changes nothing.
- Neutral: leaving the organisation ends the memberships of its projects. Somebody who comes back is added again by hand.
- Negative: a finding can be assigned only to somebody who sees the project; the server refuses the others with `assignee_not_in_project`.
- Negative: a one-time download link that a member made works for whoever holds it, until it is used or runs out, as before.
