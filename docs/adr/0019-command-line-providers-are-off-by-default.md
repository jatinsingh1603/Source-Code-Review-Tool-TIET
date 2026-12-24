# ADR-0019: Command line providers are off by default

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | provider maintainers |
| Issue | #244 (E22-04) |
| Affects | `codekavach.privacy.egress.command`, `codekavach.privacy.egress.session`, `codekavach.llm.providers.cli_bridge`, `codekavach.config.command_clients`, `docs/ARCHITECTURE.md` sections 6.3 and 7; invariant I1 |

## Context and problem statement

The architecture has always listed a provider kind `cli-bridge`: a model reached by running a program on this machine instead of over HTTP. The kind could be configured and no adapter existed. Two needs make it real. Some organisations may use a model only through a command line tool they were given. And some gateways, AgentRouter among them, answer only requests that come from client programs on their own list. CodeKavach used to get past such a list by sending the identification headers of another program, which it must not do.

A program is a different kind of recipient from an HTTP endpoint. It runs with the rights of the user, it can read files and open connections, and nothing it does passes the egress guard. How can it be offered without weakening what CodeKavach promises about what leaves?

## Decision drivers

- What CodeKavach hands over must pass the same guard, ticket and ledger as any request.
- What the program does afterwards cannot be controlled, so nobody may get this kind without asking for it, and every place that describes the recipient has to say it.
- A repository under review is untrusted: it must not be able to choose a program, an argument or a variable.
- CodeKavach states honestly which client it is.

## Considered options

1. Remove the kind. Honest, but it leaves the two needs above to home-made proxies that no ledger sees.
2. Keep sending the headers of another client to gateways that check them. Rejected: it misrepresents the program to the gateway, and the operator would carry the consequences.
3. Run the program in a sandbox without network access. Rejected as a general rule: most of these programs exist to contact a remote model, and a sandbox that lets them do so protects little. An operator whose program is local can wrap it in one, because the command is theirs.
4. Run the program behind the guard and the ledger, with nothing but the prompt handed over, and only after the operator switched the kind on. Chosen.

## Decision outcome

**Off by default.** `llm.allow_command_providers` is `false`. While it is, naming such a provider is a configuration error (CK-CFG-031), `auto` passes it over and says so, and the guard refuses it. The key is restricted and can only be tightened by a project, an environment layer above the user's file or an organisation policy, like `llm.allow_remote`. The built-in profiles `airgapped`, `bank-strict` and `offline` set it to `false`.

**The egress session runs the command.** `codekavach.privacy.egress.command` is the one module that starts it, reached only through `EgressSession`: guard first, then a `sent` ledger entry, then the ticket, then the process, then a `completed` or `failed` entry. The adapter only builds the prompt and reads the answer.

**Only the prompt is handed over**, on standard input. The command line, the variables and the client's configuration file are made from the operator's settings, because other users of a machine can read command lines. The program starts without a shell, in an empty private directory outside the project that is deleted afterwards, with a private home directory and a closed list of variables. `command_allow_env` adds names; the variables of CodeKavach itself, any that holds a secret of its vault or its integrations, and the tokens of code hosts are refused there.

**It ends.** The program has a process group of its own. The group is ended after the answer, after `llm.timeout_seconds`, when the output passes 8 MiB, and when the user interrupts a scan a second time. A process that leaves the group (`setsid`) is not reached, and neither is any when CodeKavach itself is killed. An exit code other than 0 is an error of the provider, and the candidate keeps its deterministic result.

**The tier is `public`** unless the operator writes another, so consent and the strictest floor apply also when the program claims to be local.

**Ready-made clients.** `options.client` selects Claude Code or the Codex CLI, installed by the operator, started without any tool, project file, plugin, hook, memory or session file. The presets `agentrouter_claude` and `agentrouter_codex` configure them as AgentRouter's own guides do. They identify themselves, because they are what they say.

**Terms.** A program or a subscription may forbid use by another program or for a third party's code. CodeKavach cannot know. Whoever sets the switch has to check the terms of the vendor of the program and of the gateway; the message that refuses the provider, the provider guide and this record say so.

### Consequences (positive, negative, neutral)

- Positive: the kind does what the architecture says, and no request pretends to come from another program.
- Negative: with the switch on, the statement "nothing leaves that the guard did not see" covers what CodeKavach gives to the program and not what the program does. The attestation, the report, the consent question and the known limits in the README state that.
- Negative: a vendor client adds text of its own to the request (Claude Code its name, the operating system, the private directory and the date), which the ledger does not show. The switches were checked with Claude Code 2.1.357 and Codex 0.180.0; a later release may change them.
- Neutral: the published server image contains neither client, so the presets are for the command line and for images the operator builds.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/privacy/test_command_provider.py` starts a real process and reads from it what reached it: arguments, variables, files, directory and standard input. It also covers the switch, consent, a dry run, the time limit, the output limit and a program inside the project. `tests/integration/test_command_provider_scan.py` runs a whole scan and checks the ledger, the restored names and the attestation. `tests/privacy/test_i1_single_egress.py` fails when another module of the egress path, the LLM layer or the configuration starts a process.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

**I1 gets a second exit for the same guarded bytes.** Still nothing reaches a provider without a ticket, and still only `codekavach.privacy.egress.transport` opens a connection. With the switch on, a program that CodeKavach started may open connections of its own. This is acceptable only because the operator has to ask for it, a project cannot, and every statement about the recipient names it. With the switch off I1 is unchanged.

I2 is unchanged: the prompt is rendered from a `SanitisedPayload`. I3 is unchanged: no vault variable or path is handed over. I4 holds: a program that is missing, slow, too talkative or failing gives an error code and the candidate keeps its deterministic result. I5 and I6 are unchanged: the ledger records each run before and after it.

## Links

- [Provider guide: a provider that is a command](../guide/providers.md#a-provider-that-is-a-command)
- [ADR-0003](0003-single-egress.md), [ADR-0012](0012-provider-endpoints-and-plain-http.md), [ADR-0017](0017-provider-terms-are-data.md)
- AgentRouter's guides for [Claude Code](https://agentrouter.org/docs/claude-code.html) and [Codex](https://agentrouter.org/docs/codex.html), which the two presets follow, and its [terms of use](https://agentrouter.org/docs/terms.html)
