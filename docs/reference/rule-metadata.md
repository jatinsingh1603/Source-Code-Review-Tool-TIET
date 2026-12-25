# Rule metadata

Generated from the rule models by `python -m codekavach.analysis.rules.schema`; do not edit.
A rule file is YAML. Validate it with `codekavach rules validate`. The JSON Schemas are in
`docs/schemas/rules/`.

## RuleDef

One rule: where it applies, what it matches and what a match means.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | `str` | yes | Unique id, `<language>.<class>.<specific>`, for example `python.sqli.cursor-execute-concat`. |
| `languages` | `tuple[str, ...]` | no | Languages the rule applies to (names of the `Language` enum). |
| `message` | `str` | yes | One-line statement of the problem, shown in the report. |
| `severity` | `Severity` | yes | `info`, `low`, `medium`, `high` or `critical`. |
| `confidence` | `Confidence` | yes | `low`, `medium` or `high`: how often a match is a real weakness. |
| `kind` | `Literal[vulnerability, hotspot]` | no | `vulnerability` (default) or `hotspot`: a hotspot marks code for review and asserts no weakness. |
| `metadata` | `RuleMeta` | no | What a report says about the weakness (see `RuleMeta`). |
| `match` | `MatchBlock` | no | The match block (see `MatchBlock`). |
| `taint` | `TaintSpec | None` | no | Optional taint spec: catalogue entry ids for sources, sinks and sanitisers. |
| `fixtures` | `tuple[str, ...]` | no | Paths of the positive and negative test files, relative to the pack. |

## RuleMeta

What a report says about the weakness a rule looks for.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `cwe` | `tuple[int, ...]` | no | At least one CWE number; never a Pillar and never CWE-20. |
| `owasp` | `tuple[str, ...]` | no | OWASP Top 10 ids such as `A03:2021`. |
| `asvs` | `tuple[str, ...]` | no | OWASP ASVS requirement ids such as `5.3.4`. |
| `capec` | `tuple[int, ...]` | no | CAPEC attack pattern numbers. |
| `references` | `tuple[str, ...]` | no | URLs that explain the weakness. |
| `remediation` | `str` | no | How to fix it, at most 2,000 characters. |
| `licence` | `str` | no | SPDX id of the rule's licence; `MIT` for everything under `rules/mit/`. |
| `source` | `str | None` | no | Provenance when the rule was adapted from another MIT-licensed pack. |
| `added_in` | `str` | no | Pack version that introduced the rule. |

## MatchBlock

``any`` clauses are alternatives, ``all`` must all hold and ``none`` must not hold.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `any` | `tuple[PatternClause, ...]` | no | Alternatives: at least one clause must hold. |
| `all` | `tuple[PatternClause, ...]` | no | Every clause must hold. |
| `none` | `tuple[PatternClause, ...]` | no | No clause may hold. |

## PatternClause

One clause of a match block: a pattern of one kind, with optional constraints.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `pattern` | `str | None` | no | Code pattern with metavariables. |
| `pattern_inside` | `str | None` | no | The match must lie inside code matching this pattern. |
| `pattern_not_inside` | `str | None` | no | The match must not lie inside code matching this pattern. |
| `pattern_regex` | `str | None` | no | Regular expression over the matched text (at most 512 characters). |
| `ref` | `str | None` | no | Id of another rule in the same pack, for reuse. |
| `function_regex` | `str | None` | no | Regular expression the text of the enclosing function, with its decorators, must match (at most 512 characters); combine with `none` to exclude handlers that already check. |
| `where` | `tuple[Constraint, ...]` | no | Constraints on the clause's metavariables. |

## Constraint

A condition on one metavariable: exactly one of the condition keys is expected.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `metavariable` | `str` | yes | The metavariable the condition applies to, such as `$Q`. |
| `regex` | `str | None` | no | The bound text must match this expression. |
| `not_regex` | `str | None` | no | The bound text must not match this expression. |
| `kind` | `str | None` | no | Node kind: concatenation, call, literal, identifier, attribute, interpolation or argument. |
| `is_constant` | `bool | None` | no | True when the bound node must be a compile-time constant. |
| `min_length` | `int | None` | no | Minimum length of the bound text. |
| `equals` | `str | None` | no | The bound text must equal this value. |
| `one_of` | `tuple[str, ...] | None` | no | The bound text must equal one of these values. |
| `catalogue` | `str | None` | no | The bound node must match this catalogue entry id (by symbol or pattern). |
| `inadequate_for` | `str | None` | no | The bound node must be a call to a catalogued sanitiser that does not cover this context. |

## TaintSpec

Catalogue entry ids for a taint rule; stored here, handed to the taint engine by E16-02.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `sources` | `tuple[str, ...]` | no | Catalogue entry ids of taint sources. |
| `sinks` | `tuple[str, ...]` | no | Catalogue entry ids of taint sinks. |
| `sanitisers` | `tuple[str, ...]` | no | Catalogue entry ids of sanitisers. |
| `require_path` | `bool` | no | True when a match needs a proven source-to-sink path. |

## PackManifest

The ``pack.yaml`` file of a pack.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | `str` | yes | Pack id, lower-case words joined by hyphens. |
| `version` | `str` | yes | Semantic version; part of the finding provenance. |
| `licence` | `str` | yes | SPDX id; must equal the licence directory the pack lives in. |
| `description` | `str` | no | What the pack covers. |
| `languages` | `tuple[str, ...]` | no | Languages the pack has rules for. |

## Catalogue

A ``catalogues/<language>/<framework>.yaml`` file.

Entries are listed under ``entry_points``, ``sources``, ``sinks``, ``sanitisers``, ``guards``
and ``principals``; the older flat ``entries`` list with an explicit ``kind`` is accepted too.
:meth:`items` returns every entry with its ``kind`` filled in.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | `str | None` | no | Optional id of the catalogue. |
| `language` | `str` | yes | Language the entries apply to. |
| `framework` | `str` | yes | Framework or library the entries describe. |
| `documentation` | `tuple[str, ...]` | no | Addresses of the public documentation the sinks were compared with. |
| `entry_points` | `tuple[CatalogueEntry, ...]` | no | Handlers and other places where outside data enters. |
| `sources` | `tuple[CatalogueEntry, ...]` | no | Symbols that return untrusted data. |
| `sinks` | `tuple[CatalogueEntry, ...]` | no | Symbols that are dangerous with untrusted data. |
| `sanitisers` | `tuple[CatalogueEntry, ...]` | no | Symbols that neutralise data, with the contexts they cover. |
| `guards` | `tuple[CatalogueEntry, ...]` | no | What a library offers to turn a request away; `type` is `identity`, `role`, `signature` or `open`. |
| `principals` | `tuple[CatalogueEntry, ...]` | no | Where a framework keeps who is calling, such as `req.user`. |
| `entries` | `tuple[CatalogueEntry, ...]` | no | Flat list of entries that each give their own `kind`. |

## CatalogueEntry

One entry point, source, sink or sanitiser, referred to by id from rules and taint specs.

An entry names code either by ``symbol`` (a fully qualified dotted name, matched against the
imports of the file) or by a ``pattern`` (a rule pattern). ``context`` is the output context
of a sink and ``covers`` the contexts a sanitiser is adequate for; both draw on ``CONTEXTS``.
``kind`` is taken from the section of the catalogue file the entry is listed in.

``names`` limits a metavariable of an entry-point pattern to the listed names and ``requires``
limits an entry to projects that import one of the listed packages. The taint engine reads both,
and ``seeds`` for the parameters of an entry point; a source that is a decorated parameter may
give ``seeds.object`` too.

A sink may say more exactly where its dangerous text is: ``kwargs`` names keyword arguments,
``keys`` the only keys of an object argument that count (``{text: ..., values: ...}``) and
``skip_keys`` the keys below which nothing counts. ``text_keys`` are keys whose value is code
(``$where``), so being text does not make it harmless. With ``text_only`` an object literal is
harmless as a whole, because the library binds its values, and only text is dangerous
(``where("a = " + x)`` and not ``where({a: x})``). A sanitiser with ``binds`` is a method
that passes its arguments, not its receiver, to the driver as bound values; with ``arg``, only
that argument. The
``covers`` of a source are the contexts in which the value is harmless as it arrives. The symbol
of a source may end in ``.*``: every member of an object of that class but the ``skip_keys``
(``$request->name`` of Laravel). That of a sanitiser may too: every method of the class, such as
one that gives rows of the database.

A sanitiser with ``quotes`` only escapes quotation marks, so what it returns is harmless
between quotes and nowhere else: ``id = '$id'`` and not ``id = $id``.

An entry whose last but one segment is a class also matches a call of that method on an object
whose type is not known. With ``needs_type`` it does not, which suits a static method
(``Files.delete``) and a method name that many classes have. Python and JavaScript do not
declare the class of an object, so there such an entry matches an object that the code shows to
be made by the class, or by one of the library functions in ``made_by`` (``sqlite.open``). An
entry for an SQL query also matches when its argument is written as one
(``"SELECT a FROM t WHERE ..."``), and one for a document database when it is an object. A name
in ``made_by`` that ends in ``.*`` stands for all that is reached from such an object
(``pymongo.MongoClient.*`` for ``client.shop.orders``).

With ``receiver`` the object of the call is dangerous and not an argument, as in
``path.read_text()``. ``unless`` lists arguments that make the call harmless, by name or by
index: ``{Loader: [SafeLoader]}`` for ``yaml.load(text, Loader=yaml.SafeLoader)``.

A guard is a decorator, dependency, middleware, base class or call of a library that turns a
request away; its ``type`` is one of ``GUARD_TYPES``. A principal is where a framework keeps who
is calling: ``req.user``, with the ``seeds.object`` name of the request, or an imported name
such as ``flask_login.current_user``.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | `str` | yes | Entry id, referenced from rules and taint specs. |
| `kind` | `CatalogueKind | None` | no | `entry_point`, `source`, `sink`, `sanitiser`, `guard` or `principal`; set by the section the entry is listed in. |
| `type` | `str` | no | What kind of source, entry point or guard, such as `http_param` or `identity`. |
| `symbol` | `str | None` | no | Fully qualified dotted name, matched against the imports of the file. |
| `pattern` | `str | None` | no | Code pattern that identifies the entry; use instead of `symbol`. |
| `arg` | `int | None` | no | Index of the dangerous argument of a sink. |
| `context` | `str | None` | no | Output context of a sink: html, html_attr, js, css, url, sql, nosql, shell, path, ldap, xpath, xml, header, log, template or deserialisation. |
| `covers` | `tuple[str, ...]` | no | Contexts a sanitiser is adequate for; a sanitiser covers a sink only when the sink context is listed. For a source, the contexts in which the value is harmless as it arrives. |
| `names` | `dict[str, tuple[str, ...]]` | no | For an entry-point pattern, the names a metavariable may stand for, for example `{VERB: [get, post]}`. |
| `requires` | `tuple[str, ...]` | no | Packages of which the project must import at least one for the entry to apply; empty for always. |
| `seeds` | `EntrySeeds | None` | no | For an entry point, the parameters that hold outside data (see `EntrySeeds`). |
| `kwargs` | `tuple[str, ...]` | no | Keyword arguments of a sink that are dangerous, besides the one at `arg`. |
| `keys` | `tuple[str, ...]` | no | For a sink that also takes an object, the only keys whose values are dangerous, such as `text`. |
| `skip_keys` | `tuple[str, ...]` | no | Keys of an object argument, at any depth, whose values are harmless, such as `$eq`. For a source whose symbol ends in `.*`, the members that are not outside data. |
| `text_keys` | `tuple[str, ...]` | no | Keys of an object argument whose value is a script, such as `$where`. |
| `text_only` | `bool` | no | True for a sink whose argument is dangerous as text and harmless as an object literal. |
| `binds` | `bool` | no | True for a method that passes its arguments, or only `arg`, to the driver as bound values. |
| `needs_type` | `bool` | no | True when a call matches only if the class of its object is known; for static methods and for method names many classes have. |
| `made_by` | `tuple[str, ...]` | no | For an entry with `needs_type` in Python or JavaScript, further library functions and classes that make such an object, such as `sqlite.open`. |
| `receiver` | `bool` | no | True when the object of the call is dangerous and not an argument, as in `path.read_text()`. |
| `unless` | `dict[str, tuple[str, ...]]` | no | Arguments that make the call of a sink harmless, by name or by index, with the values that do, such as `{Loader: [SafeLoader]}`. |
| `quotes` | `bool` | no | True for a sanitiser that only escapes quotation marks, so that its result is harmless between quotes and nowhere else. |
| `description` | `str` | no | What the entry is. |

## EntrySeeds

Which parameters of an entry point hold outside data when the framework calls it.

``params``: ``none``; ``path``, those the route text names; ``first``, the request object;
``after_first``, those after the request object; ``all``, every one the framework does not
fill itself. ``skip_types`` and ``skip_defaults`` name the annotations and default calls that
mark a parameter the framework fills. A type in ``skip_types`` may hold ``*`` for any text, and
one that starts with ``!`` is an exception (``I[A-Z]*`` and ``!IFormFile``). ``converts`` says
that the framework converts a value to its annotated type before the call, so an ``int``
parameter holds a number. ``decorators`` are the decorators under which a parameter still holds
outside data, such as ``Valid``: when any are listed, a parameter with another one
(``@AuthenticationPrincipal user``) is the framework's. With ``scalars`` a parameter whose type
is a class is the framework's too: it injects services and database records, and only text,
numbers and arrays come from the route.

``object`` is the name the source entries use for the request object (``request``, ``req``,
``ctx``), so that a handler may call it something else. It is the first parameter, or the one
whose annotation is in ``object_types``. ``object_skip`` names its members that the server
fills, such as ``app``. ``attributes`` names attributes of ``self`` that hold outside data in a
method, such as the ``kwargs`` of a Django view.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `params` | `Literal[none, path, first, after_first, all]` | no | `none`, `path` (named in the route text), `first` (the request object), `after_first` or `all`. |
| `type` | `str` | no | Source kind the seeded parameters get, such as `http_param`. |
| `skip_types` | `tuple[str, ...]` | no | Annotations of parameters the framework fills itself, such as `Request`. |
| `skip_defaults` | `tuple[str, ...]` | no | Default calls that mark an injected parameter, such as `Depends`. |
| `decorators` | `tuple[str, ...]` | no | Decorators that leave a parameter outside data, such as `Valid`; when any are listed, a parameter with another one is filled by the framework. |
| `scalars` | `bool` | no | True when the framework fills every parameter whose declared type is a class, so only text, numbers and arrays hold outside data. |
| `converts` | `bool` | no | True when the framework converts a value to its annotated type before the call. |
| `object` | `str` | no | Name the source entries use for the request object, such as `req`; the handler may name it differently. |
| `object_types` | `tuple[str, ...]` | no | Annotations that mark the request object; without any it is the first parameter. |
| `object_skip` | `tuple[str, ...]` | no | Members of the request object that the server fills, such as `app`. |
| `attributes` | `tuple[str, ...]` | no | Attributes of `self` that hold outside data in a method, such as `kwargs`. |

## Example

```yaml
id: python.sqli.cursor-execute-concat
languages: [python]
message: SQL query built by string concatenation
severity: high
confidence: medium
metadata:
  cwe: [89]
  owasp: ["A03:2021"]
  asvs: ["5.3.4"]
  capec: [66]
  licence: MIT
  remediation: Use a parameterised query and pass values as parameters.
  references: ["https://cwe.mitre.org/data/definitions/89.html"]
  added_in: "1.0.0"
match:
  any:
    - pattern: $CUR.execute($Q)
      where:
        - metavariable: $Q
          kind: concatenation
  none:
    - pattern: $CUR.execute($Q, $PARAMS)
```
