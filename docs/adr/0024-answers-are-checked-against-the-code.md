# ADR-0024: The answer of the model is checked against the code before the rating

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | review pipeline maintainers |
| Issue | #247 (E23-02) |
| Affects | `codekavach.analysis.verify` (new), `codekavach.core.pipeline`, `codekavach.llm` prompts and schemas, `codekavach.privacy.restore`, `codekavach.risk`, reports, server and dashboard; invariants unchanged |

## Context and problem statement

A dismissal lowers the confidence of a finding, and the finding moves down the list. It could rest on a sanitiser that does not exist, that sits on another path, or that protects against another flaw, and nobody would notice. The corrected code that the model writes was shown as it came, although it can contain the same flaw. Both can be tested on the machine that runs the scan, because the code, the call graph and the rules are there. What is tested, when, and what follows from a failure?

## Decision drivers

- No deterministic finding is removed, and a model alone does not lower one on a reason that is wrong.
- Nothing further leaves the machine, and the client's files are not written.
- A reader is told what was tested, not more. No wording says that a correction is right.
- An answer that cannot be tested is not punished for it.

## Considered options

1. Ask the model again to check itself. That is the second look (section 7.2 of the architecture). It stays, but it is one more opinion.
2. Test inside `rate`. Rejected: rating would need the parser, the taint engine and the files, and its cache key would no longer hold.
3. A stage of its own between `restore` and `rate` that publishes the results as codes. Chosen.

## Decision outcome

**The stage.** `verify` is in the default pipeline order after `restore`. It needs the candidates and reads the restored answers, the files and the disclosed slices. It publishes `verdicts.checks` and changes no answer. When it fails as a whole the scan goes on: every dismissal is then set aside, because an error must not be a way to rank a finding lower, and the rest is rated without it. It is left out when `llm.enabled` is false. A person may skip it with `scan.skip_stages`; the configuration of a scanned project may not (ADR-0006).

**What the model is asked for.** The triage and review prompts have two more fields: the name of the sanitiser or guard that a dismissal rests on, and its line. The corrected code and its language are fields of their own instead of a part of the remediation text. An example that contains a stand-in the model was not given is dropped as a whole.

**The reason.** A cited line must be in the slice that was disclosed. A named sanitiser must be at the line given, on the way from the source to the sink, and in the catalogue for this kind of flaw or able to reject a value for what it is: it raises, or it decides a branch that never gets to the sink, because the value was compared with something, looked up in a list or given to a function that judges it. A test that a value is there, is text, has a length or is missing from a list rejects nothing that matters and does not count. A test of how a value begins counts for addresses and paths, and one of how it ends for addresses; the rest of a query, a command or a page stays open. A comparison with something that the same request supplies does not count, nor a pattern that it supplies. Every value of the finding has to be settled: for a data flow each part of the reported source that gets to the call, and for a finding without a path each parameter and each outside value in the dangerous argument that is not declared as a number. A check of one of them does not excuse another. Whether a pattern or a project function that judges the value is strict enough is not decided here.

| Result | Dismissal | Confirmation |
|---|---|---|
| the reason holds | accepted as before | as before |
| the reason does not hold, or the check ends with an error | set aside: rated as undecided, "needs review" | marked "rationale not supported", rating unchanged |
| there is nothing to test (not a data flow, no sanitiser named, no path) | as before | as before |

**The example.** The rule that reported the finding runs on the example: a pattern rule with the rule engine, a taint finding with the taint engine, where the names that were tainted in the original function are tainted in the example. The original function is run first in the same way. If the rule does not fire on it, a silent rule would say nothing about the example, so the result is "could not be checked". The same result is given for another language, code that does not parse, code over the size limits, a finding of an external engine, a guard or a project function that the rule cannot judge, and a program that is started with an argument list and without a shell, because the catalogue lists the call and not the way it is made. It is also given when a call has the name of a dangerous one but the example does not say where it comes from, and when another built-in rule for the same weakness still reports the example. A test in the example that only asks whether the value is there does not hide a flaw.

**What is shown.** "The same rule no longer fires on this example", "the same flaw is still present" (the example is left out, the guidance stays) or "could not be checked" with the reason.

**Suggestions.** An issue suggested by the model whose line or name was not in the disclosed code is dropped, and the reports and the scan page say how many were.

### Consequences (positive, negative, neutral)

- Positive: a dismissal with an invented reason no longer moves a finding down.
- Negative: some correct dismissals are set aside, for example when the code is made safe by a function that neither the catalogue nor the code shows to be safe. A person then decides, which is what the finding asks for.
- Neutral: the prompts have new versions, so answers in the response cache are asked again once.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/unit/analysis/verify` holds the cases of both checks, including code made to be slow. `tests/integration/test_evidence_check.py` runs scans with scripted answers: the rank with a dismissal that was set aside equals the rank without a model, the number of ledger entries is the same with and without the stage, no socket is opened, and the hash of the project directory does not change.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The stage runs after restoration and sends nothing (I1): only the egress transport may import a network client, and the import contracts check that. The two new answer fields come back in pseudonym space and are restored like the others (I3). The corrected code is parsed in memory, is not executed and is not written to the project. Log lines contain counts only.

## Links

- [Architecture, section 7.4](../ARCHITECTURE.md)
- [ADR-0007: pipeline contracts](0007-pipeline-contracts.md)
- [ADR-0021: discovery](0021-discovery-is-asked-for-and-kept-apart.md)
