# ADR-0003 exception: Google token exchange for opt-in sign-in

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-12 (records the sign-in added on 2026-11-15) |
| Deciders | CodeKavach maintainers |
| Issue | #337 |
| Affects | `codekavach.server.auth.google`; `.importlinter`; `docs/reference/cli-network-behaviour.md` |

This record is an amendment to [ADR-0003](0003-single-egress.md) under its exception procedure. It supersedes nothing.

## Context and problem statement

The server offers "Sign in with Google" (OpenID Connect, authorisation-code flow with PKCE) as an opt-in. The browser visits `accounts.google.com` itself, but the server has to exchange the authorisation code for an ID token at Google's token endpoint. That is an outbound connection from a module other than the egress transport.

## Decision drivers

- A shared installation needs sign-in without the operator handing out passwords.
- The egress ledger stays a complete record of what leaves the machine for an LLM; this path must be unable to carry code, mappings or payloads.
- Nothing in a default or air-gapped installation may open a connection.

## Considered options

1. **Password sign-in only.** No new network path, but no federated sign-in.
2. **Route the exchange through the egress transport.** The transport takes a `SanitisedPayload` and writes a ledger entry per send; a token exchange is neither.
3. **One dedicated module, off unless configured (chosen).**

## Decision outcome

`codekavach.server.auth.google` may import `httpx`.

**Destination class.** Google's OAuth 2.0 token endpoint, a constant in the module (`TOKEN_URL`); no setting, request or model output can change it.

**What crosses the connection.** The authorisation code Google issued to the browser, the OAuth client id and client secret, the callback URL and the PKCE verifier. The module takes no project, scan, finding, mapping or payload as input.

**Policy of the call.** HTTPS with certificate verification, a 10 second timeout, redirects not followed, and any failure or non-200 answer ends the sign-in (fail closed). The environment's proxy settings are honoured.

**Availability.** Off unless `CODEKAVACH_GOOGLE_CLIENT_ID` and `CODEKAVACH_GOOGLE_CLIENT_SECRET` (or their `_FILE` forms) are both set. When off, the sign-in routes answer 404.

**Who may sign in (added 2026-12-23, #290).** The operator must name a domain, an address or `*`. With credentials and no such choice the feature stays off and the start-up banner says why. The first version admitted every verified Google account in that case, so a forgotten setting opened the server to anyone. Refusing to start was considered and rejected: it would also take down the local sign-in of an installation that is being upgraded, which protects nobody further. A listed domain admits only accounts that carry Google's `hd` claim, that is accounts the domain's organisation manages: an address of the domain is not enough, because a personal Google account opened under it stays verified after its owner has left. A listed address needs no such claim.

### Consequences (positive, negative, neutral)

- Positive: federated sign-in without a second general-purpose network path.
- Negative: an installation that enables it tells Google that a person signed in, and when; it depends on Google being reachable for that sign-in method.
- Neutral: this is identity traffic, not code egress, so it is not written to the egress ledger.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `.importlinter`: contract `i1-single-egress` lists `codekavach.server.auth.google -> httpx` in `ignore_imports`.
- `tests/unit/repo/test_importlinter_config.py` pins the full list of modules granted an exception.
- `tests/privacy/test_import_contracts.py` plants a network import in another server module and checks that the contract still breaks.
- `tests/integration/server/test_server_google_sso.py` covers the off state, the empty allow-list, the explicit `*`, the request sent to the token endpoint (mocked) and the failure paths.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

- I1: unchanged in meaning. The exception is not LLM traffic, is named, is limited to one module, and takes no payload.
- I2, I3, I5 and I6: unchanged; the module imports nothing from `codekavach.llm` or `codekavach.privacy`.
- I4: unchanged; no privacy step is involved.

## Links

- [ADR-0003: Single egress](0003-single-egress.md)
- Issue #337
