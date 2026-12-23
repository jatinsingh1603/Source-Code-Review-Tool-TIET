# ADR-0003 exception: OpenID Connect issuer for opt-in sign-in

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-21 |
| Deciders | CodeKavach maintainers |
| Issue | #269 |
| Affects | `codekavach.server.auth.oidc`; `.importlinter`; `docs/reference/cli-network-behaviour.md` |

This record is an amendment to [ADR-0003](0003-single-egress.md) under its exception procedure. It supersedes nothing.

## Context and problem statement

Hosted and organisation installations sign people in through their own identity provider (Microsoft Entra ID, Okta, Keycloak and others), not only Google. OpenID Connect needs the server to read the issuer's discovery document and key set, and to exchange the authorisation code for an ID token. Those are outbound connections from a module other than the egress transport.

## Decision drivers

- An organisation needs its own single sign-on, and #269 asks for a standard OpenID Connect flow with signature checks.
- The egress ledger stays a complete record of what leaves the machine for an LLM; this path must be unable to carry code, mappings or payloads.
- Nothing in a default or air-gapped installation may open a connection.

## Considered options

1. **Google sign-in only.** No new path, but no sign-in for organisations on another provider.
2. **Route the calls through the egress transport.** The transport takes a `SanitisedPayload` and writes a ledger entry per send; discovery and token exchange are neither.
3. **One dedicated module, off unless configured (chosen).**

## Decision outcome

`codekavach.server.auth.oidc` may import `httpx`.

**Destination class.** The one issuer the operator configured (`CODEKAVACH_OIDC_ISSUER`, `https://` only): its discovery document, and the key-set and token endpoints that document names, which must also be `https://`. No request or model output can change the destination.

**What crosses the connection.** To the discovery and key-set endpoints, nothing but the request itself. To the token endpoint: the authorisation code the issuer gave the browser, the client id and secret, the callback URL and the PKCE verifier. The module takes no project, scan, finding, mapping or payload as input.

**Policy of the call.** HTTPS with certificate verification, a 10 second timeout, redirects not followed, and any failure or non-200 answer ends the sign-in (fail closed). Discovery and keys are cached for an hour. The environment's proxy settings are honoured.

**Availability.** Off unless `CODEKAVACH_OIDC_ISSUER`, `CODEKAVACH_OIDC_CLIENT_ID` and `CODEKAVACH_OIDC_CLIENT_SECRET` (or their `_FILE` forms) are all set. When off, the sign-in routes answer 404.

**Who may sign in (added 2026-12-23, #290).** `CODEKAVACH_OIDC_ALLOWED_DOMAINS` must name a domain or `*`; without it the feature stays off and the start-up banner says why. For an issuer that serves one organisation `*` is the natural value, but the server cannot tell such an issuer from a public one, so the operator states it.

### Consequences (positive, negative, neutral)

- Positive: single sign-on with any standard issuer, with the ID token's signature checked against the issuer's keys.
- Negative: an installation that enables it tells its issuer that a person signed in, and when; that sign-in method depends on the issuer being reachable.
- Neutral: this is identity traffic, not code egress, so it is not written to the egress ledger.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `.importlinter`: contract `i1-single-egress` lists `codekavach.server.auth.oidc -> httpx` in `ignore_imports`.
- `tests/unit/repo/test_importlinter_config.py` pins the full list of modules granted an exception.
- `tests/unit/server/test_oidc.py` checks signatures and claims against a fake issuer; `tests/integration/server/test_server_oidc.py` covers the off state and the round trip with the network replaced.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

- I1: unchanged in meaning. The exception is not LLM traffic, is named, is limited to one module, and takes no payload.
- I2, I3, I5 and I6: unchanged; the module imports nothing from `codekavach.llm` or `codekavach.privacy`.
- I4: unchanged; no privacy step is involved.

## Links

- [ADR-0003: Single egress](0003-single-egress.md)
- [ADR-0003 exception: Google sign-in](ADR-0003-exception-google-sso.md)
- Issue #269
