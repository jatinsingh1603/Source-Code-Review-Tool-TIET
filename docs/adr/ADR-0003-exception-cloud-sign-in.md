# ADR-0003 exception: signing in to the cloud of a model provider

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-24 |
| Deciders | CodeKavach maintainers |
| Issue | #241 (E22-02) |
| Affects | `docs/ARCHITECTURE.md` section 6.3 (I1); `codekavach.privacy.egress.identity`; `.importlinter`; `llm.providers.<id>.identity` settings; `docs/reference/cli-network-behaviour.md` |

This record is an amendment to [ADR-0003](0003-single-egress.md) under its exception procedure. It supersedes nothing.

## Context and problem statement

Vertex AI, Azure OpenAI and Amazon Bedrock are normally used with short-lived credentials: an access token of a service account, a token of an Entra application, the temporary keys of an AWS role. Without a sign-in of its own, CodeKavach needs a token that somebody exported before the scan. Such a token runs out after about an hour, in the middle of a large scan, and organisations that forbid fixed keys cannot use the product at all. Asking a cloud for a credential is an outbound connection that is neither a payload nor an LLM request.

## Decision drivers

- A scan must be able to outlast one token, and a fixed key must not be the only way in.
- The egress ledger stays a complete record of the payloads that leave the machine; its totals must not count connections that carry none.
- The connection must be provably unable to carry code, mappings, file names or findings, and its destination must not be steerable by a repository, a credential file or an answer.
- Nothing in a default or air-gapped installation may open a connection.

## Considered options

1. **Exported tokens only.** No new path, but scans end with the token.
2. **The vendors' SDKs.** They bring their own HTTP clients, proxies, metadata look-ups and retries, none of which the contract of ADR-0003 covers.
3. **Run the vendors' command-line tools** (`gcloud`, `az`, `aws`). They would have to be installed, and what they contact and store is outside CodeKavach's control.
4. **Route the calls through the egress transport.** The transport takes a `SanitisedPayload`, a ticket and a ledger entry per send; a sign-in has none of them.
5. **One dedicated module of the egress package, off unless configured (chosen).**

## Decision outcome

`codekavach.privacy.egress.identity` may import `httpx`. In the egress package only this module and the transport may.

**Destination class.** The sign-in service of the cloud that serves the configured provider, one fixed host per method:

| Method | Host |
|--------|------|
| `service_account` | `oauth2.googleapis.com` |
| `client_secret`, `workload_identity` | `login.microsoftonline.com` |
| `assume_role` | `sts.<region>.amazonaws.com` |
| `sso` | `portal.sso.<region>.amazonaws.com` |
| `metadata_server`, `instance_role` | `169.254.169.254`, the link-local address at which a cloud machine asks its own cloud |

Regions are checked against the form of an AWS region name. A service-account file whose `token_uri` names another address is refused. The sovereign clouds of Azure and the China partition of AWS use other hosts and are not covered.

**What crosses the connection.** The proof of an identity and nothing else: an assertion signed with the service-account key (the key itself stays), the secret or the federated token of the application, an AWS signature, or the token that `aws sso login` stored. The module has no payload, slice, mapping, finding or file name among its inputs.

**Policy of the client, each enforced in code and asserted in tests:**

- https with certificate verification; plain http only for the link-local metadata address, which has no other form;
- redirects are not followed; ambient proxy and netrc settings are not read; a timeout of 10 seconds; an answer above 64 KiB is refused;
- a failure is a reason code without a word of the answer, and no request is sent to the provider (fail closed);
- nobody signs in for a request that consent, `llm.allow_remote` or the host allow-list will refuse, nor in a dry run.

**Record.** Before each connection an entry is written to `ledger/sign-ins.ndjson` beside the egress ledger: the scan, the provider entry, the method and the host. It is chained and sealed as the ledger is. When the entry cannot be written, there is no connection. `codekavach privacy ledger show` lists the sign-ins and `privacy ledger verify` checks them.

**The credential.** It is held in memory for one scan, is renewed five minutes before it runs out, and is never written to disk, a log or an error. The guard and the transport are unchanged: the request that carries it goes through both.

**Availability.** Off unless a provider has an `identity` table, which a repository's own configuration file cannot add. In the `airgapped` profile the table is a configuration error (`CK-CFG-036`).

### Consequences (positive, negative, neutral)

- Positive: scans outlast a token; organisations without fixed keys can use the three clouds.
- Negative: a second module of the egress package can reach the network, and it reads long-lived secrets. It is one file, reviewable in full.
- Negative: the sign-in with a real cloud account has not been verified from this repository, whose tests use recorded forms of the services' answers.
- Neutral: the wording of I1 is unchanged; its enforcement gains one named exception.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `.importlinter`: contract `i1-single-egress` lists `codekavach.privacy.egress.identity -> httpx` in `ignore_imports`, and `tests/unit/repo/test_importlinter_config.py` fixes the list of granted modules.
- `tests/privacy/test_import_contracts.py` plants a network import in another module of the egress package, which breaks `i1-single-egress`.
- `tests/unit/privacy/egress/test_identity.py` covers each method, each policy item and the renewal.
- `tests/privacy/test_provider_endpoints.py` covers the way through the session: the provider gets the token and never the secret, no payload reaches the sign-in service, and a refused sign-in sends nothing.
