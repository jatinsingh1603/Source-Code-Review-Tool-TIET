# ADR-0037: Provider adapters of other distributions are named, not guessed

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | provider maintainers |
| Issue | #241 |
| Affects | `codekavach.llm.providers.registry`, `codekavach.llm.providers.plugin` (new), `codekavach.core.plugins`, `codekavach.config`; invariants unchanged |

## Context and problem statement

Adapters are published as entry points of the group `codekavach.providers`. The lists of the command line and the server read that group with the `[plugins]` settings of the run, but a scan built its adapter from a fixed table. An adapter that the operator had disabled was therefore used all the same, and one that somebody had installed was listed and never used. An adapter is given the API key and every sanitised payload. Which adapter may serve a provider, and how much of what it says is believed?

## Decision drivers

- What the lists show is what a scan does.
- The program that receives the key is chosen by the operator, never by what happens to be installed.
- The guard and the ledger do not depend on the care of a plugin's author.
- The configuration can be checked without running a plugin.

## Considered options

1. Let a plugin replace a built-in kind when it registers the same name. Rejected: installing a package would then change who handles the key of an existing entry.
2. Let a plugin add a kind of its own. Rejected: the kind decides the trust tier, the endpoint and the terms, and they are checked before any plugin is loaded.
3. One kind `custom` whose `adapter` names the entry point. Chosen.

## Decision outcome

**One lookup.** `resolve_adapter` finds the entry point through the plugin registry with the `[plugins]` settings of the run. `plugins.disable = ["provider:<name>"]` therefore stops a scan with a reason, and the configuration check says so before the scan starts.

**Built-in kinds are ours.** A built-in kind is served by CodeKavach's own adapter. An entry point of another distribution with the same name is ignored, and a log event names both entry points.

**A plugin is named twice.** A provider with `kind = "custom"` sets `adapter = "<name>"` and `base_url`, and `plugins.allow_distributions` lists the distribution by name. An empty list, which allows every other plugin, is not enough here. Both settings are restricted, so a scanned repository cannot set them. Two allowed distributions that claim one name are both named in the error, and neither is used.

**A plugin prepares and reads.** `PluginAdapter` fills in the provider, the model, the payload hash, the task and the prompt of a request from the settings, the payload and the task. Text that a plugin declares as its own is searched for client names like the rest of the body. A plugin cannot answer in place of the network, and its errors are reported by class.

**The provider is a public one** until the operator sets `trust_tier`, wherever `base_url` points.

### Consequences (positive, negative, neutral)

- Positive: the lists, the connection test, a scan and the report use one adapter.
- Negative: an adapter that writes its own words into the body is blocked when one of them is a name of the client. It has to keep its envelope small.
- Neutral: the unused `base.ProviderRegistry`, `base.probe_provider` and `Transport.probe` are gone. The connection test is `codekavach.llm.providers.probe`.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/unit/llm/test_adapter_plugins.py` covers the choice of the adapter and what a plugin may decide. `tests/integration/cli/test_scan_llm_lifecycle.py` runs a scan through an adapter of another distribution and refuses the same scan once the adapter is disabled.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. A plugin is code that runs in the process, so the allow-list is a control of the supply chain and no sandbox. Within that limit I1, I2 and I6 hold for its requests as for all others: it receives a sanitised payload, the guard searches the whole body, and the egress session writes the ledger and sends.

## Links

- [ADR-0003](0003-single-egress.md): single egress
- [ADR-0012](0012-provider-endpoints-and-plain-http.md): provider endpoints
- [Publishing a plugin](../developer/publishing-a-plugin.md)
