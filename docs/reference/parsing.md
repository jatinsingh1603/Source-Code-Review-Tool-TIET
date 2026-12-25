# Parsing: languages and what analyses them

The parse stage (epic E07) reads each source file with a tree-sitter grammar and the language's own rules (a `LanguageSpec`): which nodes are identifiers, string literals and comments, how names are scoped, which functions a file defines, and which imports it makes. The privacy layer depends on these results, so a language is added only with a conformance corpus and an identifier-exhaustiveness test.

## Supported languages

| Language | Extensions | Spec | Deep engine named in `docs/research/INSIGHTS.md` section 5.2 | Integrated in this build |
|---|---|---|---|---|
| Python | `.py`, `.pyi` | `specs/python.py` | Pysa | no |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` | `specs/javascript.py` | atom / Joern JS frontend | no |
| TypeScript | `.ts` | `specs/javascript.py` (shared walker) | atom / Joern JS frontend | no |
| Java | `.java` | `specs/java.py` | SpotBugs with Find Security Bugs, Infer | no |
| Go | `.go` | `specs/go.py` | gosec, govulncheck | no |
| Kotlin | `.kt`, `.kts` | `specs/kotlin.py` | SpotBugs with Find Security Bugs, Infer | no |
| PHP | `.php`, `.phtml`, `.php5` | `specs/php.py` | Joern PHP frontend | no |
| C# | `.cs` | `specs/csharp.py` | the .NET analyzers | no |
| Ruby | `.rb`, `.rake`, `.gemspec`, `.ru` | `specs/ruby.py` | Brakeman (client-installed only) | no |
| C | `.c`, `.h` | `specs/c.py` | Clang Static Analyzer through CodeChecker, Infer | no |
| C++ | `.cpp`, `.cc`, `.cxx`, `.c++`, `.hpp`, `.hh`, `.hxx`, `.h++` | `specs/cpp.py` (shares `specs/c_family.py`) | Clang Static Analyzer through CodeChecker, Infer | no |

"Deep engine" means an analyser that follows data across functions and needs the project to build. Where the last column says no, a file of that language is parsed and sliced by CodeKavach's own tree-sitter rules only, and a report must say that no deep engine looked at it. A language that has no spec is not parsed at all; the stage records `no_language_spec` for each of its files and the coverage artefact lists them.

`codekavach doctor` lists one `parsing:grammar:<language>` check per supported language, with the pinned grammar version. All grammars come from one pinned `tree-sitter-language-pack` release (`PINNED_PACK_VERSION` in `codekavach.parsing.loader`). The parse cache key contains the language and its grammar version, so bumping the pin of one language invalidates the cached results of that language only; a change of the pack release itself invalidates every entry.

## Scoping rules

The symbol table attributes every identifier to a binding scope or to `external` (a name the file does not declare). The rules differ by language and each has a test in `tests/unit/parsing/`.

| Language | Rules that matter for renaming |
|---|---|
| Java | A field is visible in every method of its class by its bare name; a local or parameter of the same name shadows it, and `this.x` names the field. Blocks, `for` headers, `catch` clauses, `try`-with-resources and lambdas open scopes. An anonymous class opens a class scope whose parent is the enclosing method. Pattern variables bind in the enclosing scope. Annotation names are identifiers; names after a dot and method-call names that no declaration binds are external. |
| Go | `:=` in an `if`, `switch` or `for` header binds for the whole statement including the `else` chain. A receiver and named results are parameters. A function literal is a function scope. Field and method names are declared in the type's scope, which a bare name in another function does not reach. A name after a selector, a label and the blank identifier are external or unbound. Exported and unexported names are declared alike. |
| Kotlin | Top-level declarations bind in the file scope. A class body, a companion object and an object declaration open class scopes. An extension function binds its name in the file and its parameters in its own scope; the receiver type is a use. A lambda opens a function scope; the implicit `it` is unbound. Destructuring declares each component. |
| PHP | A function opens a scope and a block does not. `global $x` binds `$x` to the file scope and `static $x` declares a function local. A closure has its own parameters; a `use` clause names the outer variable. Class properties bind in the class; `$this->name` is external. |
| C# | Blocks, methods, local functions and lambdas open scopes. A pattern variable and a `using var` declaration are declared where they appear. Members bind in the class. |
| Ruby | The file, a module, a class, a method and a block each open a scope; block parameters and block-local `;` names are local to the block. `@name` and `@@name` bind in the enclosing class body, so every method of the class shares them. A call with a receiver is external; a bare call is a use. |
| C | File, function and block scope; a `for` initialiser is scoped to the loop. Struct and union members bind in the struct. |
| C++ | As C, plus: a namespace shares the enclosing scope, class members bind in the class, a lambda opens a function scope, a template parameter is declared where the template is, and names in a `using` declaration or after `::` are external. |

## Import classification

Each import is classified as `stdlib`, `internal` or `third_party`, and an import that cannot be resolved is `internal` so that it is renamed rather than kept.

| Language | `stdlib` | `internal` | `third_party` |
|---|---|---|---|
| Java | `java.*`, `javax.*`, `jdk.*` | a package whose directory exists under the project root or a conventional source root (`src/main/java`, `src/test/java`, `src`, `app/src/main/java`) | any other package |
| Go | a path whose first element has no dot | a path under the `module` line of `go.mod`, a relative path, or a first element that names a project directory | any other path |
| Kotlin | `kotlin.*`, `kotlinx.*`, `android.*`, `androidx.*` and the Java platform | a package whose directory exists under a source root (`src/main/kotlin`, `src/main/java`, `src` and their `app/` forms) or a project directory | any other package |
| C# | `System.*`, `Microsoft.*`, `Windows.*` | a namespace whose first segment is a `<RootNamespace>` or `<AssemblyName>` of a `*.csproj`, or a project file's name | any other namespace |
| PHP | a built-in function, class or interface (bundled list, `data/php_builtins.txt`) | a namespace under a PSR-4 prefix of `composer.json` (`autoload`, `autoload-dev`); an included path inside the project | a namespace under a PSR-4 prefix of a `composer.lock` package; an include under `vendor/` |
| Ruby | a first path element in the bundled standard-library and default-gem list (`data/ruby_stdlib.txt`) | `require_relative`, a relative path, or a file or directory under `lib/` or `app/` | a gem declared in `Gemfile` or resolved in `Gemfile.lock` |
| C | `#include <...>` of a C standard or POSIX header (`data/c_headers.txt`) | `#include "..."`, or an angle-bracket header found under the project's `include/` or `src/` | any other angle-bracket header |
| C++ | as C plus the C++ standard headers (`data/cpp_headers.txt`), and the `std` namespace | as C, plus a namespace that names a project directory | as C |

`data/platform_namespaces.txt` lists the packages of the Java platform and the namespaces of .NET and ASP.NET Core. The classification above does not read it; the privacy checks do, to tell the name of a public package in an import from a client's word (`tools/gen_platform_namespaces.py` regenerates it). `data/python_api.txt` lists what the standard library of Python and the listed third-party packages export, for the same checks (`tools/gen_python_api_names.py`).

Whatever none of these rules settles is `internal` and counted as conservative: a PHP namespace no manifest names, a Ruby `require` that matches nothing, a C++ namespace outside `std`.

`go.mod`, `composer.json`, `composer.lock`, `Gemfile`, `Gemfile.lock` and `*.csproj` are read as untrusted text: at most 256 KiB each, JSON parsed as data and the others matched by regular expressions (no XML parser, no Ruby), and nothing in them is executed. At most 64 `*.csproj` files are read, four directory levels deep, without following symbolic links.
