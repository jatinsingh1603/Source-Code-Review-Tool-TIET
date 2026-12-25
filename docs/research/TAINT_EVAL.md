# Taint engine: precision and recall on KavachBank

Measured by `tests/integration/taint/test_precision_recall.py` (E17-03). The whole of
`fixtures/kavachbank/services` is analysed as one project: summaries bottom-up over the call graph,
then every function with them, using the shipped default catalogues and the default settings
(`taint.max_depth = 5`, `taint.recursion_iterations = 3`, `taint.unknown_callee = propagate`).
A candidate matches a planted weakness when the CWE is equal and the primary location is within one
line of the planted line in the same file. Raw numbers:
`docs/research/results/taint-precision-recall-kavachbank.json` (regenerate with
`CODEKAVACH_RECORD_TAINT=1 uv run pytest tests/integration/taint/test_precision_recall.py`).

Scope: the six planted classes that are a source reaching a sink (SQL injection, command injection,
path traversal, SSRF, insecure deserialisation, reflected XSS). Weak cryptography, missing
authorisation and IDOR are rule or semantic findings and are not scored here.

## Result

Engine version 0.1.0.dev0, measured on 2026-12-23: recall 0.83, precision 0.83.
The test fails if a later change gives a lower figure than the recorded one.

| Measure | Value |
|---|---|
| Planted weaknesses in scope | 6 |
| Found | 5 (recall 0.83) |
| Certain candidates in the scored classes | 6, of which 5 match a planted weakness (precision 0.83) |
| Uncertain candidates | 1 |
| Negative controls in scope | 6, with 1 certain hit |

Found: SQL injection (KB-VULN-001), command injection (002, from the JSON body a handler in another
file reads with `request.get_json()`), path traversal (003), SSRF (004, which needs the cross-file
summary: the route handler is in one file and the request is in another), reflected XSS (010).

## The miss and the false positive, explained

* KB-VULN-005 (`pickle.loads` in `serialisation.py`): in the sample, the vulnerable function is a
  plain helper taking its data as a parameter and nothing in the project calls it from a handler.
  Without a caller or a framework entry point the parameter has no source, so the engine reports no flow. This is the intended
  behaviour of an entry-point-seeded analysis and is the recall cost of it; a library-mode
  setting that seeds every public parameter is a possible follow-up and would trade precision.
* The one control hit is KB-SAFE-010 (`renderGreetingSafely`, `escapeHtml(req.query.name)`): the
  engine does not know that the application's own `escapeHtml` neutralises HTML. Project-defined
  sanitisers are not modelled; the summary of `escapeHtml` is a pass-through, which is the
  conservative reading.

## Limits of this measurement

One small synthetic application with one planted instance per class: the figures are a smoke
measurement, not an estimate of production performance. The public benchmark subsets (OWASP
Benchmark and similar) are not run here; they are fetched at test time under the licence rule of
the issue and are not part of this result.

## What the engine does not follow

A flow through one of these is missed, so the absence of a taint finding is not a proof:

* an object that fits a TypeScript interface when its class does not say `implements`, Python
  properties, and a variable that can hold objects of two classes (the first one counts);
* methods of an object that a function builds and returns (`module.exports = () => ({ run() {} })`),
  `Object.assign(exports, ...)`, and names computed at run time;
* the parameter of a callback that the library fills from an argument
  (`[value].forEach((item) => run(item))`), and what an inner function assigns to a variable of the
  function around it;
* the text that a callback returns to a TypeORM method (`Raw((alias) => ...)`,
  `set({ a: () => ... })`), and a computed key of an object (`orderBy({ [name]: 'ASC' })`);
* in the languages with declared types, what reflection, an annotation processor or a generated
  class adds (a Lombok accessor is followed as a getter, a mapper that is generated at build time is
  not), and the text of a query that an annotation or an XML mapping holds;
* a method with a common name (`get`, `fetch`, `run`) on an object of a Python or JavaScript library
  when neither the code nor an annotation says where the object was made, as for a parameter without
  one, unless the text of a query is written out in the call or in the same function;
* a library that no catalogue names; [the list of dangerous calls](../reference/rule-coverage.md#dangerous-calls)
  says which are known. Cypher (Neo4j), Elasticsearch and Redis scripts are not;
* the request message of a gRPC method, which no source or entry point of the catalogues names;
* in PHP, a variable that one file sets and another uses after `include`, variable variables,
  `extract`, `$GLOBALS`, a method whose name is computed, and what a Blade or Twig template prints;
* in C#, what a Razor view (`.cshtml`) prints, `ViewBag` and `dynamic` objects, a request object that
  a mediator hands to its handler (`mediator.Send(new FindOrder(id))`), and the code in the `get` and
  `set` of a property at the place where it is read or written: a property counts as a field.

A call on an object of which only an interface, an abstract class or a base class is declared is
followed into every class of the project that implements or extends it, and into those that fit a
Python `Protocol` by the names and parameters of its methods. Which of them runs is decided when the
program is put together, so such a flow is marked uncertain; in the languages with declared
types the only implementation in the project is taken to be the one that runs. At most 32 implementations are
followed for one call; with more, the call also counts as one of an unknown function.

An array of PHP is followed by its keys when they are written out (`$row['name']`); one key that is
computed stands for all of them. What a query builder, a Laravel model or a Doctrine repository
returns counts as rows of the database, not as the values that selected them, so stored attacks are
not reported. `json_encode` is taken to make text harmless in a page, which holds for its default
flags.

In C#, `XmlDocument`, `XmlReader` and `JsonConvert` count as dangerous only in a class that also has
the setting that makes them so (an `XmlUrlResolver`, `DtdProcessing.Parse`, a `TypeNameHandling` other
than `None`), because their defaults are safe since .NET Framework 4.5.2; `Content(...)` counts as a
page only when its type is `text/html`. An interpolated string given to `FromSql`, `SqlQuery` or
`ExecuteSql` of Entity Framework Core is a query with parameters; in a file with
`using System.Data.Entity` it is finished text.

A value tested against a list (`ALLOWED.contains(x)`, `in_array($x, $allowed)`,
`Url.IsLocalUrl(x)`) is harmless in the branch that runs when the test succeeds, and after the test
when the other branch leaves the function. The test speaks for that value only: another member of
the same form, another element of the same list and a value whose key was looked up
(`array_key_exists("host", $in)`) stay outside data, and a list of refused values vouches for
nothing. It also speaks for the value the tested one was taken from when only case or surrounding
spaces differ (`x.trim()`). When the host of a parsed address was tested (`new URL(x).hostname`,
`parse_url($x, PHP_URL_HOST)`), a request or a redirect to the address is harmless; the address is
still outside data for a page, a query, a command or a file path. A redirect to text that begins with a path or with a full host name is taken to stay there.

The other way round, these give a candidate that a reviewer has to dismiss: a value checked by its
`typeof`, a value formatted by `pg-format`, a click option with a numeric type, and one entry of a
Python dictionary when another entry of it is outside data.
