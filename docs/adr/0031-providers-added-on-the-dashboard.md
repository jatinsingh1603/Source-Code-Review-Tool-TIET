# ADR-0031: A provider added on the dashboard stays inside the machine's allow-list

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | server maintainers |
| Issue | #273 (E32) |
| Affects | `codekavach.server.provider_definitions`, `codekavach.server.provider_checks`, routes `/providers/definitions`, `/providers/checks`, `/providers/selection`, `/providers/{id}/conformance`, `llm.providers.<id>.terms`; invariants unchanged |

## Context and problem statement

A provider could be added in a configuration file only. The dashboard needs a form for it. A form that takes an address and a key reference decides where the server connects to and which of its secrets it sends there. That is the shape of a request forgery (CWE-918) and of a leaked key.

## Decision drivers

- An account on the dashboard, a stolen one included, must not be able to point the server at a host of its own choosing.
- A key belongs to one recipient.
- What the page says about a provider is measured or configured, never assumed.

## Considered options

1. Adding a provider also puts its host on the egress allow-list. Rejected: the allow-list would then say only what somebody typed into the same form.
2. Each organisation defines providers of its own. Rejected for now: the endpoint of a provider is a property of the server's network, and organisations share that.
3. A server operator defines providers, within the allow-list of the server's configuration. Chosen.

## Decision outcome

**Who.** `settings:write` in the default organisation, as for the other settings of the whole server (ADR-0014). Every organisation may use the provider, each with a key of its own.

**Where to.** A definition is either a hosted service that ships with the release, at its own address, or a request protocol and an address. The host of an address must be on `privacy.egress.provider_host_allowlist`, an address on the server's own machine included. The configuration file permits such an address without an entry, because whoever writes that file has the machine; a web form does not show that. Commands (`cli-bridge`), recordings and the cloud kinds that sign with the machine's credentials cannot be defined here. The transport still checks each name's addresses before it connects.

**With which key.** Without a reference, the key of a definition is `CODEKAVACH_PROVIDER_<ID>_API_KEY` or the organisation's own. It is never the variable of the vendor whose protocol is spoken: with `ANTHROPIC_API_KEY` set, a gateway for the Anthropic protocol does not receive it. Another reference has to be on the operator's list, as before. A change of protocol or address deletes the keys that organisations saved for the provider, and so does deleting it. An id that a preset or the configuration file uses cannot be taken; if the file takes the id later, the file's entry is used and the definition is not, because merged the key of one could go to the host of the other.

**What it does.** A conformance run asks the configured provider two constant questions through the guard, the ledger and the transport and measures six things (`codekavach.llm.providers.conformance`). What could not be measured is skipped, never passed. Health checks and runs are kept for the organisation that asked, the last 20 of each kind, with the id of their ledger entries.

**What it keeps.** `llm.providers.<id>.terms` holds what the operator read about retention and training, in the form of the terms file (ADR-0017). It works in a configuration file as well.

### Consequences (positive, negative, neutral)

- Positive: a stolen operator session can choose among hosts that somebody with the machine already allowed. It cannot send a key to a host off that list, nor an organisation's saved key to a host it was not saved for.
- Negative: the first provider on a new host takes two people or two steps. The form lists the allowed hosts, and a refusal names the setting to change.
- Neutral: a definition that a later release cannot read is left out and logged, so that one bad entry does not stop every scan. The page lists it, so that it can be changed or deleted.
