# `rules/`

Native rule packs (YAML) for the rule engine. Owning epic: E16.

```
rules/<licence>/packs/<pack-id>/pack.yaml
rules/<licence>/packs/<pack-id>/<class>/<rule-id>.yaml
rules/<licence>/catalogues/<language>/<framework>.yaml
```

`rules/mit/` is bundled with CodeKavach. Any other top-level directory (named after its SPDX
licence) is user-installed and is never shipped: content whose terms forbid redistribution or use
in a service must not enter the MIT build. A rule's `metadata.licence` must equal the directory it
lives in (`CK-RULE-012`).

Check a tree with `codekavach rules validate rules/mit`. The rule format is described in
`docs/reference/rule-metadata.md`.

## How a rule matches, and how to test one

Patterns are snippets of the target language. `$X` captures one subtree, `$...X` a run of siblings,
`_` any one node and `...` any run of siblings or statements. A name used twice must bind the same
text (whitespace collapsed). A string `"..."` matches any string literal. A rule matches at an
anchor node, taken from the first `pattern`: `any` clauses are alternatives, every `all` clause
must also hold at that node and no `none` clause may hold there (not elsewhere in the file).

The matcher is built in this repository and compares tree-sitter trees; it is not an ast-grep
wrapper and compiles no tree-sitter queries. A query cannot say "any run of statements" or "any
argument list", and ast-grep would add a second pattern engine between the DSL and the trees the
parse stage already builds. The grammar version is part of the cache key, so a grammar bump is a
cache miss, not a silent change of behaviour. The `Matcher` interface hides the backend.

A fixture lives at `tests/fixtures/rules/<language>/<rule-id>.<ext>`. A comment line
`# ruleid: <rule-id>` asserts a match on the next code line, `# ok: <rule-id>` asserts none and
`# todoruleid: <rule-id>` records a known gap (counted, does not fail the test). The comment token follows
the language. A match that no annotation covers fails the test.

```text
codekavach rules test [--pack ID] [--rule ID] [--fixtures DIR] [--update]
```

`--update` rewrites annotations from what the rule does now and is refused when `CI` is set.

## Catalogues and the default pack (E16-03)

`catalogues/<language>/<framework>.yaml` names, per language and framework, the symbols that are
sources of untrusted data, dangerous sinks and sanitisers. A `symbol` is a fully qualified dotted
name (`os.system`, `flask.request.args`) matched through the file's imports, so `import os as o`
and `from os import system` still resolve while a local variable called `os` does not; an
unresolved receiver falls back to the last two segments and gives a *partial* match, which lowers
the candidate's confidence by one step and sets `rule.resolution=partial`. An entry may use a
`pattern` instead of a `symbol`. `context` (sinks) and `covers` (sanitisers) draw on one closed
vocabulary: `html`, `html_attr`, `js`, `css`, `url`, `sql`, `nosql`, `shell`, `path`, `ldap`, `xpath`,
`xml`, `header`, `log`, `template`, `deserialisation`. A `where` item
`{metavariable: $X, inadequate_for: html_attr}` holds when `$X` is a call of a catalogued
sanitiser that does *not* cover that context; the candidate then carries
`sanitiser.inadequate` and `sanitiser.required_context`.

### Entry points: which functions a framework calls

An `entry_points` entry tells the taint engine that a framework calls a function, and which of its
parameters then hold outside data. `type` is `http_handler`, `message_consumer`, `scheduled_task`
or `cli_entry`; the first step of a path that starts there says so, for example "from the route
handler at line 12", and the candidate carries `taint.entry_point`. The `pattern` has one of these
forms:

| Form | Example |
|---|---|
| decorated function | `"@$APP.route(...)\ndef $F(...): ..."`, or `"@$VERB(...)\n$M(...) { ... }"` for TypeScript |
| method of a class with a known base | `"class $C($BASE):\n    def $VERB(self, request, ...): ..."`, or `"class $C extends $BASE { $VERB(...) { ... } }"` |
| registration of a handler `$H` for a route `$P` | `"django.urls.path($P, $H, ...)"`, `"$R.$VERB($P, ..., $H)"` |
| signature | `"function $F($REQ, $RES, ...) { ... }"` |
| declared types of all parameters | `"func $F($W net/http.ResponseWriter, $R *net/http.Request)"` |

`names` lists what a metavariable may stand for (`{VERB: [get, post]}`), and `requires` limits the
entry to projects that import one of the listed packages. A registered handler is followed through
imports, `View.as_view()` and a wrapping call such as `login_required(view)`. `seeds.params` chooses
the parameters:

* `path`: those the route text names, as in Flask;
* `after_first`: those after the request object, as in Django;
* `first`: the request object itself, as in Express and Koa;
* `all`: every parameter except those the framework fills, which `skip_types` (annotations) and
  `skip_defaults` (calls such as `Depends`) describe, as in FastAPI. With `decorators`, a parameter
  under any other decorator is the framework's as well: `@Valid form` holds what the client sent,
  `@AuthenticationPrincipal user` does not.

`seeds.object` is the name the source entries use for the request object, so that `ctx.query` is also
found in a handler that calls it `context` or takes `({ query })`. It is the first parameter, or the
one annotated with a type of `object_types`. `object_skip` lists its members that the server fills
(`app`, `session`): reading one of them in the handler is not outside data. `seeds.attributes` names
attributes of `self` that the framework fills from the route, such as the `kwargs` of a Django view.

A function with several routes is judged by the widest of them. When entries of several frameworks
match, the one whose package (`framework` or `requires`) the file imports is used. A function named
in a `skip_defaults` call, such as `Depends(get_page)`, takes its parameters from the request like a
handler. What it is known to return of them is outside data in the handler; a value that went through
a function that is not in the project is not, because a dependency usually returns such an object
(a session, a user record).

A typed route converter (`<int:id>`) and, with `converts: true`, a numeric annotation make the value
harmless in a query and a command. An annotation or converter that lists its values (`Literal["a", "b"]`, an
enumeration of the project, `<any(new, sale):kind>`) makes it harmless everywhere. A TypeScript
annotation does not, because nothing checks it at run time; a NestJS `ParseIntPipe` does. A source `pattern` of the form `"@Param(...) $X"` marks a
parameter by its own decorator. A pattern of no known form is reported in the log and has no effect.

### Sinks that take a query

A database call mixes the dangerous text with values the driver sends separately, so an entry can
say which part counts. `keys` names the only members of an object argument that hold query text
(`text` in `pool.query({text, values})`); `skip_keys` names members that are harmless at any depth
(`$eq` in a MongoDB filter); `text_keys` names members that hold a script (`$where`), for which being
text is no protection; `kwargs` names keyword arguments. With `requires`, a common method name
such as `execute` or `find` is a sink only in a project that imports the library. An entry whose
method is called on an object of unknown type, or on one another file of the project exports, matches
by name and the candidate carries `taint.sink_match=method`. `needs_type: true` switches that off,
so the entry matches only when the class of the object is known. Give it to a static method
(`org.bson.Document.parse`) and to a method name that many libraries share.

In Python and JavaScript nothing declares what a library returns, so for an entry with `needs_type`
the code has to show where the object was made: by the class itself, or by a function in `made_by`
(`asyncpg.create_pool.acquire`; `pymongo.MongoClient.*` for all that is reached from it). With
`receiver: true` the object of the call is the dangerous part (`path.read_text()`), and `unless` lists
arguments that make the call harmless, by name or index (`unless: {Loader: [SafeLoader]}`).

Take the names from the public documentation of the library and give its address in `documentation`
at the top of the file. Each sink needs a line in `tests/fixtures/taint/<language>` that reaches it and
one that calls it safely; `tests/integration/taint/test_known_calls.py` names the entries without.
Then run `python -m codekavach.analysis.rules.coverage`, which writes the list of
[dangerous calls](../docs/reference/rule-coverage.md#dangerous-calls).

The `nosql` context is about query operators, not quotes: `{"$ne": null}` needs an object, so any
value turned into text or a number is harmless there. A source may list `covers` for contexts in
which it arrives harmless; a route parameter is always text and covers `nosql`. A sanitiser with
`binds: true` is a query-builder method such as `filter_by` or `bindparams`: its arguments (with
`arg`, only that one), not the query it is called on, become bound values. It matches by method name
unless the call resolves to another library. An npm scope or subpath is written with dots, so
`@prisma/client` is `prisma.client`.

A sanitiser with `quotes: true` only escapes quotation marks (`mysqli_real_escape_string`,
`MySqlHelper.EscapeString`), so its result is harmless in `name = '$name'` and not in `id = $id`. The
engine reads the literal text in front of the value: after `=`, `(`, `,`, `ORDER BY` and the like, outside
quotes, the value counts as untrusted again. Where the text does not say, for example when the piece
before it comes from another function, the value stays harmless and no flow is reported.

Authoring helpers beyond E16-02: a catalogue id ending in `.*` selects every entry with that
prefix (`python.sink.shell.*`); the kinds `parameter`, `request_derived`, `dynamic_string` and
`constant_binding` (a literal, or a name assigned exactly one literal); `function_regex` on a
clause requires its regular expression to match the text of the enclosing function including its
decorators and without its comments, which is how a `none` clause says "this handler already checks"; `regex` and
`not_regex` also test the value a lone local name was assigned. A rule with `kind: hotspot` yields
a `CandidateKind.HOTSPOT` candidate: an observation for the reasoning step, not a finding.

In Java, Go and C# the constraints read declared types: a parameter or variable of a numeric, date or
service type (`long`, `UUID`, `Connection`, `context.Context`) is neither `request_derived` nor a
part that makes a string dynamic, and a part named like a constant (`TABLE`) does not count either.
A Go pattern is a statement and a Java pattern needs no closing semicolon.

The `default` pack (`packs/default/`, one directory per weakness class) is original CodeKavach
work under the MIT licence; every rule says so in `metadata.source`. `docs/reference/rule-coverage.md`
is generated from it (`uv run python -m codekavach.analysis.rules.coverage`) and lists what each
language covers and what it does not. `public_names()` returns every catalogue symbol: these are
the names the pseudonymiser's public allow-list keeps in clear (ARCHITECTURE section 6.2 step 4)
so that sources, sinks and sanitisers stay recognisable in a sanitised payload; an operator who
adds a private catalogue adds the same names through `privacy.public_allowlist_extra`.
