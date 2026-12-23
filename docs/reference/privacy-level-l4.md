# Privacy level L4: abstract facts

At L4 no line of client code leaves the machine. For each candidate the prepare stage builds a bundle of facts, each one a kind and a few values from a closed vocabulary, renders them as numbered lines, and adds one question from a fixed set. The model reviews that text with the `abstract_triage` task and must cite the fact lines its answer rests on. The restore stage maps each cited line back to a real file and line on the trusted side. Design: [ADR-0010](../adr/0010-privacy-level-semantics.md); issues #254 (facts) and #255 (triage).

## The fact schema

Every fact has an id (`f1`, `f2`, ...), a kind and named values. The vocabularies are in `src/codekavach/privacy/ir/vocab.py` (version `VOCABULARY_VERSION`); adding a word is a version bump. A value that is not in its vocabulary is refused with `privacy_validation_failed`, never sent.

- **source**: where the tainted value comes from (an HTTP parameter, a header, a file read, the environment, ...), with its parameter position.
- **sink**: the kind of operation it reaches (`sql_execute`, `os_command`, `file_path`, ...) and the public API that performs it, such as `sqlite3.connect`. Only API names from public libraries are allowed; a project's own function names never are.
- **sanitiser**: the kinds of sanitiser seen on the path (parameterised query, escaping, allow-list check, ...), or `none`.
- **path**: the number of steps, string concatenations and distinct sinks on the path.
- **guard**: the kinds of check seen (authentication, authorisation, ownership comparison, ...) and whether each comes before or after the source.
- **control**, **type**, **framework**, **literal_shape**: the control-flow shape around the sink, the coarse type of the value, the web framework in use and the shape of literals on the path (for example "SQL with a placeholder"), never the literal itself.

A fact bundle is hashed. The trusted side keeps a `FactIndex` that maps each fact id to the real locations it came from; the index never leaves the machine and is carried to the restore stage as the `privacy.facts` artefact, not in the payload.

## The question set

Version 1 has one template per family. The family comes from the candidate's CWE: injection (SQL, OS command, XSS, LDAP, XPath, expression language), traversal and SSRF, deserialisation, authorisation, crypto, and a generic template for anything else. Each template fills in fact values only and asks three things: is this exploitable as written, which CWE applies, and what is the fix pattern. `privacy.ir.question_set_version` pins the set; only version 1 exists.

## A worked example

The text below is exactly what one L4 payload carries for a SQL injection candidate. `tests/unit/privacy/ir/test_payload.py` pins it against `tests/unit/privacy/ir/golden/l4_injection_v1.txt`.

```text
# codekavach abstract facts v1
candidate: cwe-89 language=python
f1 source http_param param_index=0
f2 sink sql_execute api=sqlite3.connect
f3 sanitiser none
f4 path path_length=3 concat_count=2 distinct_sinks=1
f5 guard authentication_check position=after_source
question set: v1 injection vocabulary=v1
question: A value of kind http_param reaches a sink of kind sql_execute using the API sqlite3.connect after 3 steps and 2 string concatenations; the statement built has skeleton class none; the sanitisers observed on the path are none; the guards observed are authentication_check(after_source). Is this exploitable as written, which CWE applies, and what is the fix pattern?
```

## Answers

The answer schema (`src/codekavach/llm/schema/abstract.py`) puts the analysis first, then the verdict, then `cited_facts` (fact line numbers) and `missing_facts`. A citation of a line that is not a stated fact is dropped. An answer that decides yes or no without citing one stated fact is refused (`answer_cites_no_stated_fact`). An answer may abstain: `is_vulnerable: null` with the fact kinds it would need in `missing_facts`. An abstention is kept on the finding, counted in the scan summary (`candidates_abstained`, `abstained_fact_kinds`) and listed under the report's limitations.

### Questions L4 answers well

1. Does an HTTP parameter reach a SQL execute call through string concatenation with no sanitiser? The source, sink, path and sanitiser facts state exactly that.
2. Does a path built from user input reach a file operation with no allow-list or path check? The traversal template asks it from the sanitiser and guard kinds.
3. Is a deserialiser fed from a network source? The deserialisation template needs only the source and sink kinds.

### Questions L4 cannot answer

1. Whether a project's own helper function sanitises properly. Its body is code and is never sent; the model sees only "sanitiser: none" or a known kind. It should abstain.
2. Whether an ownership check compares the right values, for example that a user may only see their own account. The facts say an ownership comparison exists, not what it compares.
3. Whether an exact threshold or constant is wrong, such as a timeout or a key size taken from configuration. Literals are sent as shapes only.

## What L4 still discloses

L4 is not "leaks nothing". A provider that receives L4 payloads learns:

- the public API names on the path (`sqlite3.connect`) and the framework in use;
- the vulnerability class asked about, through the CWE and the question family;
- the shape of each path: its length, concatenation count, sanitiser and guard kinds;
- the timing and the number of requests, which say how many candidates a scan had and roughly when it ran.

On the KavachBank fixture an L4 payload is often longer in characters than the L3 slice for the same candidate, because each fact and the question are written out in words. The difference is what is sent, not how much: L4 carries vocabulary words and public API names, and no identifier, literal or line of the project's code.

The leakage evaluation (`codekavach eval leakage`) counts no code coverage for an L4 payload, because none of its lines comes from the code, and reports identifier recovery as not applicable for the same reason: a payload of vocabulary words and question text has no identifier to recover, and matching those words (`file`, `path`, `source`) against the project's names would measure the vocabulary. An L4 run therefore has no privacy score. What does apply is the canary gate: on KavachBank no planted secret, personal datum, business term or original identifier appears in an L4 payload.

## Comparing L4 with L3

`compare_levels` in `src/codekavach/eval/detection.py` is the `l4_vs_l3` ablation. It scans one dataset at L3 and at L4 on a local provider (mock or replay; any other provider is refused), and reports for the candidates both levels reviewed: how many verdicts agree, flips each way, L4 abstentions, and the payloads and characters each level sent. With the mock provider the verdicts are canned, so the agreement figure measures the pipeline, not a model.
