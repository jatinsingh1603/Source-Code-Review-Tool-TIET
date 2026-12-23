# ADR-0012: Provider endpoints and plain HTTP

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | CodeKavach maintainers |
| Issue | #241 (E22-01), #242 (E22-02) |
| Affects | `codekavach.config.endpoints`, `codekavach.privacy.egress.guard`, `codekavach.privacy.egress.transport`, invariant I1 |

## Context and problem statement

Three places decided whether a provider's host is permitted, and they disagreed. The guard read the host of `base_url`, which is empty for a vendor used at its own endpoint, so `kind = "anthropic"` without a `base_url` was blocked even with `api.anthropic.com` on the allow-list, while the transport, which reads the real request URL, would have sent it. In the other direction the transport refused every plain-HTTP host except loopback, so a model server on the operator's own network (an Ollama container next to CodeKavach, a vLLM host on the LAN) could not be used, although `allow_insecure_http` was documented as the way to accept it.

Two questions follow. Must a vendor's own fixed host be listed by the operator? And under which conditions may a payload travel without TLS?

## Decision drivers

- The allow-list is default-deny; the operator should be able to read it as the list of places a request can go.
- A refused endpoint must say what to change, naming the host.
- A payload in clear text must not reach a public address, whatever a name server answers.
- A model on the operator's own network discloses less than any hosted one, so making it unusable works against the product's purpose.

## Considered options

1. A vendor's fixed host is allowed implicitly, as the unchanged endpoint of a preset is.
2. A vendor's fixed host must be listed, and the configuration error names it.
3. For plain HTTP: keep loopback only, and tell operators to put TLS in front of every model server.
4. For plain HTTP: accept a host on the operator's network when several independent conditions hold.

## Decision outcome

Options 2 and 4.

**One rule.** `codekavach.config.endpoints` holds the rule and reads settings only. The guard, the transport, the configuration check and the messages of `providers test`, `doctor` and the scan call it. `ProviderSettings.endpoint` is the URL the adapter uses, so the host that is checked is the host that is contacted. A region or location becomes part of a host name and must therefore look like one.

**A vendor's host must be listed.** Only the unchanged endpoint of a preset is accepted without being listed, as before. A named default provider whose host is missing is refused with CK-CFG-034 and the exact entry to add; it would otherwise run a scan in which every request is blocked.

**Plain HTTP** is accepted for a loopback address of a local provider, as before. For any other host all of these must hold:

1. `allow_insecure_http = true` on the provider;
2. the host is on `privacy.egress.provider_host_allowlist`;
3. `trust_tier` is written out as `private` or `local`; a derived tier does not count;
4. every address the name resolves to is loopback, RFC 1918 or unique-local. Link-local addresses, which include cloud metadata services, are not.

The transport resolves the name for each such request, checks all addresses and connects to those addresses, with the name in the `Host` header. It does not resolve the name a second time, so an answer that changes after the check (DNS rebinding) has no effect. Such a request never goes through the configured proxy, which could otherwise carry clear text out of the network. If a connection cannot be made the next checked address is tried; once a connection exists the body is not sent again.

An IP address in `base_url` is accepted for a provider whose tier is written out as `private` or `local` when the address is in a private range, over HTTPS or under the rule above.

**A `local` tier must be true of the address.** `trust_tier = "local"` lifts consent, `allow_remote = false` and the stricter privacy floor. Over HTTPS it was accepted for any host, so one wrong line could send lightly prepared payloads to a public address without a question. A local provider at a host that is not loopback must now be on the allow-list like any other, every address of the name must be loopback or private, and the request goes to the checked address; the certificate is still verified for the name. Otherwise the request is refused with `public_address_not_allowed`.

### Consequences (positive, negative, neutral)

- Positive: the documented examples work, self-hosted models work, and a blocked request names the setting.
- Negative: a vendor used without its preset needs one more line of configuration. The payload crosses the operator's network unencrypted when plain HTTP is accepted, and anyone on that network segment can read it.
- Negative: a `local` provider that is reached over HTTPS by a name needs its host on the allow-list, which it did not before.
- Neutral: a stored consent now records the vendor's host instead of an empty one, so consent given for such a provider is asked for once more.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

- `tests/privacy/test_provider_endpoints.py`: every hosted kind through guard and transport, listed and not listed; the example of the provider guide; regions.
- `tests/unit/privacy/test_egress_transport.py`: the matrix over scheme, tier, flag, allow-list and address class, a property test over addresses, the rebinding test and the single-send test.
- `tests/unit/config/test_validate.py`: the configuration error names the host.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I1 is unchanged: the transport is still the one place that connects, and the guard still judges every request first. I4 is strengthened: the guard now blocks a plain-HTTP target that is not permitted before a ticket exists, where only the transport did. Clear text on a private network is a new, opt-in exposure that needs four settings to agree; the threat model lists it under flow F9. The payload is prepared at the level of the provider's tier either way.

## Links

- [ADR-0003](0003-single-egress.md)
- [Provider guide](../guide/providers.md)
