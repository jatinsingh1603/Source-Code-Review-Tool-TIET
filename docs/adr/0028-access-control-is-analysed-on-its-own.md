# ADR-0028: Who may call a route is decided from the guards of the whole project

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | analysis maintainers |
| Issue | #235 |
| Affects | `codekavach.analysis.authz`, `codekavach.analysis.taint` (shared project index and route recogniser), `codekavach.analysis.rules` (two matchers and three hotspot rules removed), reports, `codekavach.privacy.route_map` (the optional question to the model), server and dashboard; invariants unchanged |

## Context and problem statement

Missing authorisation (CWE-862) and access to the records of others (CWE-639) were found by two matchers that looked at one function at a time. They knew words of banking for a record, took any decorator with a fitting name for a guard, and did not see a check made by a router, a middleware or a dependency. They reported guarded routes, missed routes about anything but accounts, and believed a guard with an empty body. How can the analysis say who may call a route and see a record, for any kind of application, and show what the answer rests on?

## Decision drivers

- A guard is what the code does, not what it is called.
- The vocabulary of one trade must not decide what is found.
- A finding must be explainable: the reader sees the route, its guards and what is missing.
- The project's route and handler names are client data. They stay on this computer.

## Considered options

1. Extend the matchers with more words and more frameworks. Rejected: a matcher sees one file, and guards are usually in another.
2. Give the question to the model. Rejected as the basis: it would send much code and could not be repeated. The model may help with what stays unclear.
3. A separate analysis over the lowered functions of the taint engine, which builds a map of the routes, their guards and the owner checks, and derives the findings from it. Chosen.

## Decision outcome

**One recogniser.** The routes come from the entry-point catalogues the taint analysis uses (`rules/mit/catalogues`), so a framework added there is known to both. The taint stage hands its lowered project to the new stage `analyse-authz`; without the taint stage the project is lowered once.

**Guards.** The candidates of a route are its decorators, its dependencies, the arguments of its registration, its class, its router and every router that is mounted around it, and the middleware of the application that is registered before it. A candidate counts when its own code can turn a request away because of who is calling (an answer of 401 or 403, an exception, a redirect), or when a catalogue lists it as a guard of a library (`access-control.yaml`). An answer of 403 alone is not enough, because a body that is too large or a token against forged requests gets one too: the function must also ask who is calling or what the caller may do. A token that a library checks counts only when the code does not go on after an error. A candidate that only has the name of a guard is reported as `authz.unverified_guard`, a point to look at, and the route is not called unguarded.

**Where and for what a guard runs.** A guard counts only for the routes it runs for. A decorator above `@app.route` wraps a function that no request reaches. A mixin after `View` in the list of base classes is never asked, which is decided with the method resolution order of Python. The hooks of a Fastify plugin are its own. A middleware is read once for each route: `asked.py` follows its branches with the path and the method of that route, so `if path.startswith("/admin") and not user` guards the routes below `/admin` and no others. What it cannot answer for certain, such as a regular expression, keeps the guard. A route that only reads and that a guard lets pass because of its method is shown as open; one for administrators is still reported.

**Owners.** A record that is looked up by an identifier of the request is covered when something that comes from the caller is compared with that record, or is part of the same query. The comparison is found by def-use across functions, not by names. A caller who is only written into the record (`UPDATE orders SET seen_by = ? WHERE id = ?`, `data` next to `where`, an audit row) does not cover it, and neither does a comparison that only writes a line to a log. A check on another record does not count. An identifier in the query or the body is weaker evidence than one in the route: it is reported only when the handler compares nothing at all with the caller. A route that needs a role is exempt, because staff may see the records of others.

**Findings.** `authz.unguarded_sibling` when at least two thirds of three or more routes of one group are guarded and this one is not; `authz.unguarded_state_change`; `authz.unguarded_admin_route` for a route that only reads and says in its text that it is for administrators; `authz.object_without_owner_check`; `authz.unverified_guard`. When no route of a project has a guard, the check may be made in front of the service, so the findings become points to look at with low confidence.

**Public routes.** Sign-in and health routes are recognised by their text, a webhook by its signature check, and a route that the code declares open (`AllowAny`, `@Public()`) is taken at its word and shown as open. The operator lists others in `analysis.authz.public_routes`. The section is restricted: a scanned project may not declare its own routes public.

**The map.** The artefact `authz.map` holds every route with its guards and its state. It is shown on the page of the scan and in an annex of the report. It is a raw-code key, so an LLM stage may not read it, and it is not part of anything an integration receives.

**A question about what stays unclear, only on request.** With `authz` in `llm.tasks` the model is asked about the routes for which no guard could be verified, one request for each router, at most `llm.authz_groups`. `privacy/route_map.py` writes the table that is sent. It has one line for each unclear route: `route_1`, the HTTP method, `handler_1`, what stands in front of it as a stand-in with its place and state (`guard_1:decorator:never_refuses`), whether the route names a record and whether an owner check was found, and a first line with the framework and four counts. The whole vocabulary is closed and checked against a grammar before the payload is built, so it is a payload of level L4 whatever the level of the scan. Three alternatives were rejected. Sending the handlers would disclose code no finding asked for, which is what `discover` is for. Sending pseudonymised route texts would show their structure. Asking about every route would spend requests on what the analysis already knows.

- A router is left out as a whole when policy withholds one of the files its rows were read from (never-send or L0), or when such a file is vendored, generated or minified.
- The routers with the most unclear routes that change something come first. They are asked about after all findings and all of discovery, within the share of `authz` and the cap on candidates.
- In a change scan only the unclear routes that were read from a changed file are asked about, like the functions of discovery.
- An answer is a suggestion. This machine marks it as confirmed only when the analysis found the same: no guard, or a guard whose code it read and that never refuses, or a record nobody compares with the caller. It never becomes a finding and never changes a row of the map.
- A project may not switch the task on or raise the number of routers in its own configuration, because the request is about something no finding asked for.

### Consequences (positive, negative, neutral)

- Positive: the findings hold for any kind of application, and a reviewer can check the map against what the application is meant to do.
- Negative: the analysis covers Python, JavaScript and TypeScript with the frameworks in the catalogues. The report says so when a scan has other languages.
- Neutral: the rule ids `py.missing-authorization`, `js.missing-authorization`, `py.insecure-direct-object-reference`, `js.insecure-direct-object-reference` and the three hotspot rules in `authorisation-hotspots/` are gone. A suppression or baseline that names one of them no longer matches.

### Known limits

- The order of a guard and a route is compared when both are registered in the same function. Between functions the guard is assumed to come first.
- A router that is mounted twice is judged by the mount with the fewest guards.
- A condition on the path that uses a regular expression, or a list that is read when the program runs, is not understood: the guard then counts for every route behind it.
- The owner check asks whether a comparison decides something, not whether it comes before the change. Two conditions of a query joined by "or" are read like two that must both hold.
- A Fastify route written as `fastify.route({ ... })` is not found.
- A comparison inside `assert` is not a check, because Python drops it with `-O`.
- A route text that is computed when the program runs is not found.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/authz` has a vulnerable and a safe form for each way to guard a route in each framework, the places where a guard does not run (`test_where_a_guard_runs.py`) and the requests it lets pass (`test_what_a_guard_lets_pass.py`), the owner checks, both sample applications and a test that the cost grows with the number of functions. `tests/integration/authz/test_route_questions.py` searches every payload in the ledger for the names of the project, and checks the withheld files, the limits, the comparison with the analysis and that a scan without the task sends nothing about routes. `tests/unit/privacy/test_route_map.py` checks the grammar. `tests/unit/analysis/authz/test_words.py` keeps kinds of records out of the word lists.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The analysis imports neither the vault nor the LLM layer. Its findings are reviewed like any other candidate, over a sanitised slice. The default scan sends exactly what it sent before.

The optional table of a router is a `SanitisedPayload` like any other: it passes the egress guard and has a ledger entry (I1, I2). It holds no name, route text or line of code, only stand-ins numbered within the one table. What a provider learns is the framework, the number of routes and of guarded routes of a router, and the methods and guard states of the unclear ones. The key of the table (`authz.asked`) is raw code and stays on this computer. A table that does not fit its grammar is not sent (I4).

## Links

- [Architecture, section 4.1](../ARCHITECTURE.md)
- [ADR-0023: typed languages share one lowering](0023-typed-languages-share-one-lowering.md)
