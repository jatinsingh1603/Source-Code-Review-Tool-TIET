# ADR-0023: Languages with declared types share one lowering

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | analysis maintainers |
| Issue | #235 |
| Affects | `codekavach.analysis.taint`, `codekavach.analysis.rules.pack`, the catalogues; invariants unchanged |

## Context and problem statement

Data-flow analysis covered Python, JavaScript and TypeScript. There a sink is found through imports (`os.system`) or, for a method, by its name alone. Java, Go, PHP and C# call almost everything on an object: `statement.execute(q)` and `task.execute(q)` differ only in the declared type of the variable. How do these languages join the analysis without a second engine and without a candidate for each method that happens to be called `execute`?

## Decision drivers

- One intermediate representation, one propagation and one kind of summary, so a flow is explained in the same way in every language.
- The declared type decides, because it is what a reviewer would look at.
- What the analysis cannot settle is said (`taint.uncertain`, `taint.sink_match=method`), not dropped.
- A word that is harmless in one language must not change the result in another.

## Considered options

1. Match methods by name, as for JavaScript. Rejected: names such as `get`, `load` and `parse` are in most classes.
2. Run the compiler or a language server of each language. Rejected: it needs a build that works and the dependencies of the project, and runs the project's build scripts.
3. Read the declared types from the syntax tree and the imports, and give each language a table of words. Chosen.

## Decision outcome

**Types name methods.** A lowering keeps the declared type of parameters, variables, fields and `new` expressions, follows the return type of methods of the project and of the library calls in its own table, and writes the qualified name (`java.sql.Statement.execute`) into the call. The catalogue names the same method. A type that only a wildcard import can explain is written `*.Statement` and matches by its simple name.

**One base class.** `lower/typed.py` holds what the languages share: scopes, fields, chains of calls, constructors, inner classes, and conversion to a declared number. A language says how its syntax tree is read. Resolution across files uses the package or namespace a file declares, then the classes that implement an interface.

**A vocabulary per language.** `vocabulary.py` says which methods build text, read an element, check a value or change their object. Python and JavaScript keep theirs; a Java word is not known in Python.

**When the type is unknown.** The method name still matches, with a lower confidence and `taint.sink_match=method`. A catalogue entry with `needs_type: true` opts out of that; static methods and names that many classes share have it.

**Common names in Python and JavaScript.** `db.get(q)` of `sqlite3` cannot match by the name of the method, because a cache, a map and a router have a `get` too. These languages do not declare what a library returns, so an entry with `needs_type` looks at what the code shows (`origins.py`): the object was made by the class or by a function in the entry's `made_by`, or an annotation names the class. The object is followed through names, fields, functions of the project and what other files export. For an SQL query it is also enough that the text is written as one, `"SELECT a FROM t WHERE b = " + x`; that match has the lower confidence of a match by name. A parameter without an annotation that is given a query built in another function is missed. `made_by` may end in `.*` for all that is reached from an object, as the collections of a `pymongo.MongoClient` are. An entry with `receiver` is about the object of the call, as in `path.read_text()`, and `unless` names the arguments that make a call harmless, as `Loader=SafeLoader` does for `yaml.load`.

**Each dangerous call has two fixtures.** An entry that no code can match looks like coverage and is none. `tests/integration/taint/test_known_calls.py` therefore asks of every sink of the languages it lists for one line in `tests/fixtures/taint` that reaches it and one that calls it safely, and the catalogue names the public documentation it was compared with (`documentation`), which the [rule coverage](../reference/rule-coverage.md#dangerous-calls) page prints.

**Declared numbers are harmless.** The compiler or the framework makes sure that an `int`, a `UUID` or a date holds one, so its text cannot carry an injection or leave a folder.

**PHP declares less.** A property without a type takes the one of its `@var` comment or of the value the constructor stores in it, an array is followed by the keys that are written out, and a function whose arguments decide what it does (`curl_setopt`, `filter_var`, `unserialize`) gets the name of what it does in that call. A class of the project that extends a class of a library counts as that class, so a Laravel form request is a request. What `array_map` returns is what the function given to it returns: one written there, held by a variable, or named as `clean(...)` or `[$this, 'clean']`. A variable that is written more than once can hold any function, so its result counts as unchecked as well. The keys of the array, which `array_map` keeps, are not followed. Because Laravel makes every member of a request a field of it, a catalogue symbol may end in `.*`; it is confined to sources and sanitisers, and the public names given to the pseudonymiser are those of the class alone.

**C# leaves the package open.** A `using` names a namespace and not a class, so most types are written `*.SqlCommand`; an alias, a `using static` or a full name settles them. A property is a field, and writing one that runs its value (`command.CommandText = sql`) is a call of `set_CommandText` as well, which the catalogue names. A method that a library adds to classes of others (`FromSqlRaw`, `Query` of Dapper) carries the name of the class that defines it. A controller finds `Request` and `Response` in its base class, and a page the controls that its `.designer.cs` file declares. A parameter whose type is an interface or is named like a service is filled by the container and is no outside data; the list is in `rules/mit/catalogues/csharp/aspnet.yaml`, where `skip_types` may hold `*` and an exception after `!`.

**A test of a value counts for the branch it leads to.** In every language, `if (allowed.Contains(x)) { use(x); }` vouches for `x` inside the braces, as `if (!allowed.Contains(x)) return;` does after it. A path counts as harmless in a file name when it was resolved first (`normalize`, `filepath.Join`, `realpath`) and then found to begin with a directory that ends in a separator, or to be in it by a comparison of whole names (`Path.startsWith`, `is_relative_to`). Without the first step `/data/../etc` passes the test, and without the separator `/data-old` does, so both keep their finding. The way from the directory to the path says the same: it starts with `..` when the path is outside (`path.relative`, `filepath.Rel`, `os.path.relpath`, `Path.GetRelativePath`). So do `os.path.commonpath([root, path]) == root`, `root in path.parents`, and `path.relative_to(root)` when the error it raises ends the branch. A call that never returns (`abort`, `os.Exit`, `process.exit`) ends the branch as `throw` does.

**An escape that a project wrote itself is read, not named.** A text in which every `<` and every `"` was replaced or removed can hold no markup, so a chain of `replace`, a `re.sub` or a `str_replace` over lists counts as an escape for HTML, whatever the function around it is called. A replacement of the first occurrence only does not, nor does one whose replacement is a function unless its pattern asks for `&`, `<` and `"` together. Turning `&lt;` back into `<` takes the escape away. Nothing is concluded for a shell, a query or a file name.

**Escaped quotes need quotes around them.** `mysqli_real_escape_string` and its relatives protect `name = '$name'` and not `id = $id`. Their catalogue entries say `quotes: true`, and the engine reads the literal text in front of the value, also when an earlier statement of the function wrote it (`$sql .= $id`, `text.Append(id)`): the state keeps how the text in each variable ends, on every way that leads there (`querytext.py`). Where that text does not say, the value counts as harmless, because most code that escapes also quotes; such a flow is missed. That is so when the text comes from another function, from a constant or the first value of a property, or from the elements of a list, and when a quote is opened on one way only, because then the program decides itself whether the value needs one.

**What a file holds is not its name.** The content read from a path that a request chose no longer counts as request data in a page, a query or a command. It still does for a parser that can run code, because whoever picks the file picks its content.

**Accessors nobody wrote.** A record has a method for each component, and Lombok adds getters and setters. The Java lowering adds the same functions, so the declared type of the field and what a setter stored are known.

### Consequences (positive, negative, neutral)

- Positive: flows are followed from a controller through a service and an interface to the query, in files that are not compiled and may not compile.
- Negative: a value that passes through reflection, generated code or a dependency-injection container without a declared type is not followed. `docs/research/TAINT_EVAL.md` lists what is missed.
- Neutral: the catalogues are longer, because they name classes and not only methods.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/taint/test_typed_languages.py` scans the projects in `tests/fixtures/taint`, in which the marked lines must have a candidate and all others must have none. `tests/unit/analysis/taint/test_lowering_java.py` and its siblings hold the rules for types and statements, `test_vocabulary.py` the separation of the languages, and `test_cost.py` that the time grows with the size of the project and not with its square.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The analysis runs locally on raw code and nothing in `codekavach.llm` may import it (I2). Catalogue symbols may only name public libraries; `test_public_names_are_dotted_api_names_of_languages_and_libraries` holds the list of their roots.

## Links

- [Architecture, section 4](../ARCHITECTURE.md)
- [Taint evaluation](../research/TAINT_EVAL.md)
