"""Import extraction and origin classification (E07-04).

Owning epic: E07.

``extract_imports(parsed)`` finds every import of a Python, JavaScript or TypeScript file,
including the dynamic forms that carry a literal argument, and ``DefaultImportResolver``
classifies the module each one names as ``internal``, ``third_party`` or ``stdlib``.
``attach_imports`` records the result on the file's ``SymbolTable`` so that
``SymbolTable.import_origin(name, scope_id)`` answers "is this name an alias of a third-party API?"
without a second pass.

**Origin versus allowlist.** ``ImportRef.origin`` is a fact about where a *module* comes from.
Whether ``flask.request.args.get`` is a public API is a policy decision about a *name*, which
belongs to the classifier of E09-02. Keep the two apart.

**Asymmetric errors, so the safe direction is "internal".** A module wrongly classified
``third_party`` keeps its names in clear and sends them to the provider (an I6 breach for a module
named after the client's business). A module wrongly classified ``internal`` only costs the model
a recognisable name. So a module string that cannot be understood at all (empty, over-long,
malformed) is classified ``internal`` and flagged ``conservative``; the stage counts those. The
rules otherwise follow the documented order and are deterministic: they read the project tree and
two bundled name lists, never the environment of the machine that runs the scan.

Untrusted input: ``tsconfig.json``, ``package.json``, ``go.mod``, ``composer.json``,
``composer.lock``, ``Gemfile``, ``Gemfile.lock`` and ``*.csproj`` come from the scanned repository.
They are read with a size cap, parsed as data (comments and trailing commas tolerated in JSON, a
regular expression for the others, so no XML parser and no Ruby interpreter is involved), unknown
fields are ignored, nothing is executed, and a path is never followed outside the project root.

Per language (E07-05b): PHP ``use`` clauses classify by the PSR-4 roots of ``composer.json``
(internal), of ``composer.lock`` packages (third-party) and a bundled built-in name list;
Ruby ``require`` by relative form, the project's ``lib/``, ``Gemfile`` gems and a bundled
standard-library list; C and C++ ``#include <...>`` by bundled header lists and
``#include "..."`` as internal; C# namespaces by ``System`` and the namespaces ``*.csproj`` files
declare; Kotlin by its platform roots and the project's source roots. Whatever none of these
settles is ``internal`` and conservative.
"""

import importlib.resources
import json
import posixpath
import re
from collections.abc import Callable, Iterable, Mapping
from functools import cache
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Final, Literal, NamedTuple, Protocol

from tree_sitter import Node

from codekavach.core.models import DataClassification, KavachModel, Language, Location
from codekavach.parsing.models import ParsedFile

if TYPE_CHECKING:
    from codekavach.parsing.symbols import SymbolTable

Origin = Literal["internal", "third_party", "stdlib"]

MAX_CONFIG_BYTES: Final = 256 * 1024
MAX_MODULE_LENGTH: Final = 512
MAX_EXTENDS: Final = 5
MAX_REFERENCES: Final = 16  # most ``references`` followed from one tsconfig.json
MAX_ALIASES: Final = 512  # most alias patterns kept of one configuration
DATA_PACKAGE: Final = "codekavach.parsing.data"
_PYTHON_ROOTS: Final = ("", "src")
_JS_SUFFIXES: Final = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
_PY_MODULE: Final = re.compile(r"\.+|\.*[^\W\d]\w*(\.[^\W\d]\w*)*")
_JS_SPECIFIER: Final = re.compile(r"(@[\w.~-]+/)?[\w.~-]+(/[^\s\\]*)?")


class UnsupportedLanguage(ValueError):  # noqa: N818 - named by the issue
    """No import rules exist for this language."""

    def __init__(self, language: Language) -> None:
        self.language = language
        super().__init__(f"no import rules for language {language.value!r}")


class ImportRef(KavachModel):
    """One import: where it points, where it comes from, and the local name it binds.

    ``module`` is the module as written (``a.b``, ``..pkg``, ``./engine``, ``node:fs``).
    ``imported`` is the member taken from it (``c`` in ``from a.b import c``, ``*`` for a wildcard
    or namespace import), ``bound`` the local name introduced and ``alias`` the ``as`` name, if
    any. ``scope_id`` is the scope the bound name lives in. ``conservative`` is true when the
    origin is ``internal`` only because the module string could not be classified.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    module: str
    origin: Origin
    alias: str | None = None
    location: Location
    imported: str | None = None
    bound: str | None = None
    scope_id: int = 0
    conservative: bool = False


class Classification(NamedTuple):
    """The origin of a module and whether it was a conservative guess."""

    origin: Origin
    conservative: bool


class ImportResolver(Protocol):
    """Classifies the module an import names."""

    def classify(self, module: str, *, project_root: Path) -> Origin:
        """``internal``, ``third_party`` or ``stdlib`` for ``module``; never raises."""
        ...


class RawImport(NamedTuple):
    """An import as the syntax tree states it, before classification."""

    module: str
    alias: str | None
    imported: str | None
    bound: str | None
    bound_start: int | None
    start: int
    end: int


# --- extraction ----------------------------------------------------------------------------


def _text(node: Node | None) -> str:
    return "" if node is None else (node.text or b"").decode("utf-8", errors="replace")


def _fielded(node: Node) -> list[tuple[Node, str | None]]:
    return [
        (child, node.field_name_for_child(index))
        for index, child in enumerate(node.children)
        if child.is_named
    ]


def _first_identifier(node: Node) -> Node | None:
    if node.type == "identifier":
        return node
    return next((c for c in node.named_children if c.type == "identifier"), None)


def _python_string(node: Node | None) -> str | None:
    """The text of a plain string literal (no f-string, no bytes), else ``None``."""
    if node is None or node.type != "string":
        return None
    start = next((c for c in node.children if c.type == "string_start"), None)
    if start is None or set(_text(start).lower()) & {"f", "b"}:
        return None
    parts = [c for c in node.named_children if c.type not in ("string_start", "string_end")]
    if any(c.type != "string_content" for c in parts) or len(parts) > 1:
        return None
    return _text(parts[0]) if parts else ""


def _assigned_to(node: Node) -> Node | None:
    parent = node.parent
    if parent is not None and parent.type == "assignment":
        left = parent.child_by_field_name("left")
        return left if left is not None and left.type == "identifier" else None
    return None


def _import_of(
    module: str,
    *,
    imported: str | None = None,
    bound: Node | None = None,
    alias: Node | None = None,
    span: Node,
) -> RawImport:
    return RawImport(
        module=module,
        alias=_text(alias) or None,
        imported=imported,
        bound=_text(bound) or None,
        bound_start=None if bound is None else bound.start_byte,
        start=span.start_byte,
        end=span.end_byte,
    )


def _python_import_statement(node: Node) -> list[RawImport]:
    found: list[RawImport] = []
    for child, field in _fielded(node):
        if field != "name":
            continue
        if child.type == "aliased_import":
            target = child.child_by_field_name("name")
            alias = child.child_by_field_name("alias")
            found.append(_import_of(_text(target), bound=alias, alias=alias, span=node))
        else:
            found.append(_import_of(_text(child), bound=_first_identifier(child), span=node))
    return found


def _python_member(child: Node, module: str, node: Node, *, binds: bool) -> RawImport:
    if child.type == "aliased_import":
        target = child.child_by_field_name("name")
        alias = child.child_by_field_name("alias")
        return _import_of(
            module,
            imported=_text(target),
            bound=alias if binds else None,
            alias=alias,
            span=node,
        )
    bound = _first_identifier(child) if binds else None
    return _import_of(module, imported=_text(child), bound=bound, span=node)


def _python_from_import(node: Node) -> list[RawImport]:
    module_node = node.child_by_field_name("module_name")
    module = "".join(_text(module_node).split())
    binds = node.type != "future_import_statement"
    if node.type == "future_import_statement":
        module = "__future__"
    found = [
        _python_member(child, module, node, binds=binds)
        for child, field in _fielded(node)
        if field == "name"
    ]
    if any(c.type == "wildcard_import" for c in node.named_children):
        found.append(_import_of(module, imported="*", span=node))
    return found


def _python_call(node: Node) -> list[RawImport]:
    function = node.child_by_field_name("function")
    name = "".join(_text(function).split())
    if name not in ("__import__", "importlib.import_module"):
        return []
    arguments = node.child_by_field_name("arguments")
    first = next(iter(arguments.named_children), None) if arguments is not None else None
    module = _python_string(first)
    if not module:
        return []
    return [_import_of(module, bound=_assigned_to(node), span=node)]


_PYTHON_HANDLERS: Final = {
    "import_statement": _python_import_statement,
    "import_from_statement": _python_from_import,
    "future_import_statement": _python_from_import,
    "call": _python_call,
}


def _js_literal(node: Node | None) -> str | None:
    """The value of a plain string (or substitution-free template) literal, else ``None``."""
    if node is None:
        return None
    if node.type == "string":
        parts = [c for c in node.named_children if c.type != "comment"]
        if any(c.type != "string_fragment" for c in parts):
            return None
        return "".join(_text(c) for c in parts)
    if node.type == "template_string":
        if any(c.type != "string_fragment" for c in node.named_children):
            return None
        return _text(node).strip("`")
    return None


def _js_clause(clause: Node, module: str, node: Node) -> list[RawImport]:
    found: list[RawImport] = []
    for child in clause.named_children:
        if child.type == "identifier":
            found.append(_import_of(module, imported="default", bound=child, span=node))
        elif child.type == "namespace_import":
            found.append(
                _import_of(module, imported="*", bound=_first_identifier(child), span=node)
            )
        elif child.type == "named_imports":
            for spec in child.named_children:
                name = spec.child_by_field_name("name")
                alias = spec.child_by_field_name("alias")
                found.append(
                    _import_of(
                        module, imported=_text(name), bound=alias or name, alias=alias, span=node
                    )
                )
    return found


def _js_import_statement(node: Node) -> list[RawImport]:
    source = node.child_by_field_name("source")
    clause = next((c for c in node.named_children if c.type == "import_clause"), None)
    require = next((c for c in node.named_children if c.type == "import_require_clause"), None)
    if require is not None:
        module = _js_literal(require.child_by_field_name("source"))
        bound = _first_identifier(require)
        return [] if not module else [_import_of(module, imported="*", bound=bound, span=node)]
    module = _js_literal(source)
    if not module:
        return []
    if clause is None:
        return [_import_of(module, span=node)]
    return _js_clause(clause, module, node)


def _js_export_statement(node: Node) -> list[RawImport]:
    module = _js_literal(node.child_by_field_name("source"))
    if not module:
        return []
    clause = next((c for c in node.named_children if c.type == "export_clause"), None)
    if clause is None:
        return [_import_of(module, imported="*", span=node)]
    return [
        _import_of(module, imported=_text(spec.child_by_field_name("name")), span=node)
        for spec in clause.named_children
    ]


def _pattern_bindings(pattern: Node) -> list[tuple[str, Node]]:
    """``(imported name, bound node)`` for each name a destructuring pattern binds."""
    found: list[tuple[str, Node]] = []
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            found.append((_text(child), child))
        elif child.type == "pair_pattern":
            key, value = child.child_by_field_name("key"), child.child_by_field_name("value")
            if key is not None and value is not None and value.type == "identifier":
                found.append((_text(key), value))
    return found


def _js_binding_target(node: Node) -> Node | None:
    """The ``variable_declarator`` an ``await``-wrapped or plain call initialises, if any."""
    parent = node.parent
    while parent is not None and parent.type in ("await_expression", "parenthesized_expression"):
        parent = parent.parent
    if parent is not None and parent.type == "variable_declarator":
        return parent.child_by_field_name("name")
    return None


def _js_call(node: Node) -> list[RawImport]:
    function = node.child_by_field_name("function")
    if function is None or (function.type != "import" and _text(function) != "require"):
        return []
    arguments = node.child_by_field_name("arguments")
    first = next(iter(arguments.named_children), None) if arguments is not None else None
    module = _js_literal(first)
    if not module:
        return []
    target = _js_binding_target(node)
    if target is not None and target.type == "object_pattern":
        bindings = _pattern_bindings(target)
        return [
            _import_of(module, imported=name, bound=bound, span=node) for name, bound in bindings
        ]
    return [_import_of(module, bound=target, span=node)]


_JS_HANDLERS: Final = {
    "import_statement": _js_import_statement,
    "export_statement": _js_export_statement,
    "call_expression": _js_call,
}


def _dotted(node: Node) -> list[Node]:
    """The identifier leaves of a Java qualified name, left to right."""
    if node.type == "identifier":
        return [node]
    leaves: list[Node] = []
    for child in node.named_children:
        leaves.extend(_dotted(child))
    return leaves


def _java_import(node: Node) -> list[RawImport]:
    """``import a.b.C;`` is module ``a.b`` taking ``C``; ``import a.b.*;`` is module ``a.b``."""
    leaves = _dotted(node)
    if not leaves:
        return []
    wildcard = any(child.type == "asterisk" for child in node.children)
    if wildcard:
        return [_import_of(".".join(_text(x) for x in leaves), imported="*", span=node)]
    if len(leaves) == 1:
        return [_import_of(_text(leaves[0]), bound=leaves[0], span=node)]
    module = ".".join(_text(x) for x in leaves[:-1])
    return [_import_of(module, imported=_text(leaves[-1]), bound=leaves[-1], span=node)]


_JAVA_HANDLERS: Final = {"import_declaration": _java_import}

_GO_VERSION_SUFFIX: Final = re.compile(r"v\d+")
_GOPKG_VERSION: Final = re.compile(r"\.v\d+(?:-unstable)?\Z")


def go_default_name(path: str) -> str | None:
    """The package name an import without an alias binds: the last path element, without a version.

    ``example.com/x/v2`` is ``x`` and ``gopkg.in/yaml.v3`` is ``yaml``.
    """
    parts = [part for part in path.split("/") if part]
    if parts and _GO_VERSION_SUFFIX.fullmatch(parts[-1]) and len(parts) > 1:
        parts.pop()
    if not parts:
        return None
    last = _GOPKG_VERSION.sub("", parts[-1])
    name = last.removeprefix("go-").removesuffix(".go").replace("-", "_").replace(".", "_")
    return name if name.isidentifier() else None


def _go_import_spec(node: Node) -> list[RawImport]:
    path_node = node.child_by_field_name("path")
    if path_node is None:
        return []
    path = "".join(_text(c) for c in path_node.children if c.type.endswith("_content"))
    if not path:
        return []
    name = node.child_by_field_name("name")
    if name is not None and name.type == "package_identifier":
        return [_import_of(path, bound=name, alias=name, span=node)]
    if name is not None and name.type == "dot":
        return [_import_of(path, imported="*", span=node)]
    if name is not None:
        return [_import_of(path, span=node)]  # imported for its side effects: binds nothing
    default = go_default_name(path)
    return [RawImport(path, None, None, default, None, node.start_byte, node.end_byte)]


_GO_HANDLERS: Final = {"import_spec": _go_import_spec}


def _leaf_names(node: Node, types: frozenset[str]) -> list[Node]:
    if node.type in types:
        return [node]
    found: list[Node] = []
    for child in node.named_children:
        found.extend(_leaf_names(child, types))
    return found


_KOTLIN_NAMES: Final = frozenset({"simple_identifier"})


def _kotlin_import(node: Node) -> list[RawImport]:
    """``import a.b.C`` is module ``a.b`` taking ``C``; ``import a.b.C as D`` binds ``D``."""
    path = next((c for c in node.named_children if c.type == "identifier"), None)
    if path is None:
        return []
    leaves = _leaf_names(path, _KOTLIN_NAMES)
    alias = next(
        (c for a in node.named_children if a.type == "import_alias" for c in a.named_children),
        None,
    )
    if not leaves:
        return []
    if any(
        c.type == "wildcard_import" or (not c.is_named and c.type == "*") for c in node.children
    ):
        return [_import_of(".".join(_text(x) for x in leaves), imported="*", span=node)]
    if len(leaves) == 1:
        return [_import_of(_text(leaves[0]), bound=alias or leaves[0], span=node)]
    module = ".".join(_text(x) for x in leaves[:-1])
    return [
        _import_of(
            module,
            imported=_text(leaves[-1]),
            bound=alias or leaves[-1],
            alias=alias,
            span=node,
        )
    ]


_KOTLIN_HANDLERS: Final = {"import_header": _kotlin_import}

_CS_NAMES: Final = frozenset({"identifier"})


def _csharp_using(node: Node) -> list[RawImport]:
    """``using A.B;`` imports a namespace; ``using X = A.B;`` binds the alias ``X``.

    ``using static A.B.C;`` takes every static member of the class ``C``, as Java's
    ``import static a.b.C.*;`` does, and is stated in the same way.
    """
    alias = node.child_by_field_name("name")
    target = next((c for c in node.named_children if alias is None or c.id != alias.id), None)
    if target is None:
        return []
    module = ".".join(_text(x) for x in _leaf_names(target, _CS_NAMES))
    if not module:
        return []
    if alias is not None:
        return [_import_of(module, bound=alias, alias=alias, span=node)]
    return [_import_of(module, imported="*", span=node)]


_CSHARP_HANDLERS: Final = {"using_directive": _csharp_using}


_PHP_PATH_NAMES: Final = frozenset({"name"})


def _php_path(node: Node | None) -> str:
    r"""``App\Models\User`` from a ``qualified_name``, ``namespace_name`` or ``name`` node."""
    if node is None:
        return ""
    return "\\".join(_text(x) for x in _leaf_names(node, _PHP_PATH_NAMES))


def _php_clause(clause: Node, prefix: str, span: Node) -> RawImport | None:
    r"""One ``use`` clause: ``A\B\C`` is module ``A\B`` taking ``C``; ``as D`` binds ``D``."""
    target: Node | None = None
    alias: Node | None = None
    seen_as = False
    for child in clause.children:
        if not child.is_named:
            seen_as = seen_as or child.type == "as"
            continue
        if child.type in ("qualified_name", "namespace_name", "name"):
            if seen_as:
                alias = child
            elif target is None:
                target = child
    path = _php_path(target)
    if prefix:
        path = f"{prefix}\\{path}" if path else prefix
    path = path.lstrip("\\")
    if not path:
        return None
    module, _, member = path.rpartition("\\")
    if not module:
        module = member
    bound = alias
    if bound is None and target is not None:
        names = _leaf_names(target, _PHP_PATH_NAMES)
        bound = names[-1] if names else None
    return _import_of(module, imported=member, bound=bound, alias=alias, span=span)


def _php_use(node: Node) -> list[RawImport]:
    r"""``use A\B;``, ``use A\B as C;``, ``use function A\f;`` and ``use A\{B, C as D};``."""
    found: list[RawImport] = []
    prefix = ""
    for child in node.named_children:
        if child.type == "namespace_name":
            prefix = _php_path(child)
        elif child.type == "namespace_use_clause":
            raw = _php_clause(child, "", node)
            if raw is not None:
                found.append(raw)
        elif child.type == "namespace_use_group":
            for clause in child.named_children:
                if clause.type == "namespace_use_clause":
                    raw = _php_clause(clause, prefix, node)
                    if raw is not None:
                        found.append(raw)
    return found


def _string_literal(node: Node | None) -> str | None:
    """The text of a string literal with no interpolation, else ``None``."""
    if node is None:
        return None
    parts = [c for c in node.named_children if c.type not in ('"', "'")]
    if node.type in ("string", "encapsed_string", "string_literal") and len(parts) <= 1:
        if not parts:
            return ""
        return _text(parts[0]) if parts[0].type in ("string_content", "string_value") else None
    return None


def _php_include(node: Node) -> list[RawImport]:
    """``require``, ``require_once``, ``include`` and ``include_once`` with a literal path."""
    argument = next(iter(node.named_children), None)
    while argument is not None and argument.type == "parenthesized_expression":
        argument = next(iter(argument.named_children), None)
    path = _string_literal(argument)
    if not path:
        return []
    return [_import_of(path, span=node)]


_PHP_HANDLERS: Final = {
    "namespace_use_declaration": _php_use,
    "require_expression": _php_include,
    "require_once_expression": _php_include,
    "include_expression": _php_include,
    "include_once_expression": _php_include,
}

_RUBY_LOADERS: Final = frozenset({"require", "require_relative"})


def _ruby_require(node: Node) -> list[RawImport]:
    """``require "x"`` and ``require_relative "x"`` with a literal argument.

    A ``require_relative`` path is recorded with a leading ``./`` when it has no leading dot or
    slash of its own, so that the module string alone says it is relative to the file.
    """
    method = node.child_by_field_name("method")
    if method is None or _text(method) not in _RUBY_LOADERS or node.child_by_field_name("receiver"):
        return []
    arguments = node.child_by_field_name("arguments")
    if arguments is None:
        return []
    values = [c for c in arguments.named_children if c.type != "comment"]
    if len(values) != 1:
        return []
    path = _string_literal(values[0])
    if not path:
        return []
    if _text(method) == "require_relative" and not path.startswith((".", "/")):
        path = f"./{path}"
    return [_import_of(path, span=node)]


_RUBY_HANDLERS: Final = {"call": _ruby_require}


def _c_include(node: Node) -> list[RawImport]:
    """``#include <x.h>`` is module ``<x.h>``; ``#include "x.h"`` is module ``x.h``."""
    path = node.child_by_field_name("path")
    if path is None:
        return []
    if path.type == "system_lib_string":
        text = _text(path).strip()
        return [_import_of(text, span=node)] if len(text) > 2 else []  # longer than "<>"
    literal = _string_literal(path)
    return [_import_of(literal, span=node)] if literal else []  # a macro-named include is skipped


def _cpp_scope_path(node: Node) -> str:
    """``std::filesystem`` from a qualified or nested namespace node."""
    names = _leaf_names(node, frozenset({"namespace_identifier", "identifier", "type_identifier"}))
    return "::".join(_text(x) for x in names)


def _cpp_using(node: Node) -> list[RawImport]:
    """``using namespace std;`` imports ``std``; ``using std::string;`` takes ``string``."""
    if any(not c.is_named and c.type == "namespace" for c in node.children):
        target = next(iter(node.named_children), None)
        path = _cpp_scope_path(target) if target is not None else ""
        return [_import_of(path, imported="*", span=node)] if path else []
    target = next((c for c in node.named_children if c.type == "qualified_identifier"), None)
    if target is None:
        return []
    path = _cpp_scope_path(target)
    module, _, member = path.rpartition("::")
    if not module:
        return []
    names = _leaf_names(target, frozenset({"identifier", "type_identifier"}))
    return [_import_of(module, imported=member, bound=names[-1] if names else None, span=node)]


def _cpp_namespace_alias(node: Node) -> list[RawImport]:
    """``namespace fs = std::filesystem;`` binds ``fs`` to module ``std::filesystem``."""
    alias = node.child_by_field_name("name")
    children = [c for c in node.named_children if alias is None or c.id != alias.id]
    path = _cpp_scope_path(children[-1]) if children else ""
    if alias is None or not path:
        return []
    return [_import_of(path, bound=alias, alias=alias, span=node)]


_C_HANDLERS: Final = {"preproc_include": _c_include}
_CPP_HANDLERS: Final = {
    "preproc_include": _c_include,
    "using_declaration": _cpp_using,
    "namespace_alias_definition": _cpp_namespace_alias,
}


_HANDLERS: Final[dict[Language, Mapping[str, Callable[[Node], list[RawImport]]]]] = {
    Language.PYTHON: _PYTHON_HANDLERS,
    Language.JAVASCRIPT: _JS_HANDLERS,
    Language.TYPESCRIPT: _JS_HANDLERS,
    Language.JAVA: _JAVA_HANDLERS,
    Language.GO: _GO_HANDLERS,
    Language.KOTLIN: _KOTLIN_HANDLERS,
    Language.CSHARP: _CSHARP_HANDLERS,
    Language.PHP: _PHP_HANDLERS,
    Language.RUBY: _RUBY_HANDLERS,
    Language.C: _C_HANDLERS,
    Language.CPP: _CPP_HANDLERS,
}


def extract_imports(parsed: ParsedFile) -> tuple[RawImport, ...]:
    """Every import of ``parsed`` in source order, from one pass over its syntax tree.

    Raises:
        UnsupportedLanguage: ``parsed.language`` has no import rules.
    """
    handlers = _HANDLERS.get(parsed.language)
    if handlers is None:
        raise UnsupportedLanguage(parsed.language)
    if parsed.tree is None:
        return ()
    found: list[RawImport] = []
    stack = [parsed.tree.root_node]
    while stack:
        node = stack.pop()
        handler = handlers.get(node.type)
        if handler is not None:
            found.extend(handler(node))
        stack.extend(reversed(node.named_children))
    found.sort(key=lambda raw: (raw.start, raw.bound_start or 0))
    return tuple(found)


# --- classification ------------------------------------------------------------------------


@cache
def _name_list(filename: str) -> frozenset[str]:
    text = (importlib.resources.files(DATA_PACKAGE) / filename).read_text(encoding="utf-8")
    return frozenset(
        line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")
    )


def platform_roots() -> frozenset[str]:
    """The first segments Java, Kotlin and C# keep for their platforms (``java``, ``System``)."""
    return _JAVA_PLATFORM.union(*_PLATFORM_ROOTS.values())


def platform_namespaces() -> frozenset[str]:
    """Packages of the Java platform and namespaces of .NET and ASP.NET Core."""
    return _name_list("platform_namespaces.txt")


def python_stdlib_names() -> frozenset[str]:
    """Top-level standard-library module names bundled with CodeKavach."""
    return _name_list("python_stdlib.txt")


@cache
def python_api_names() -> Mapping[str, frozenset[str]]:
    """What the standard library and widely used packages export, by top-level package.

    The names are those of four characters or more: modules, classes, functions and constants.
    """
    lines = _name_list("python_api.txt")
    return {
        package: frozenset(names.split())
        for package, _, names in (line.partition(": ") for line in lines)
    }


def python_stdlib_submodules() -> frozenset[str]:
    """Standard-library modules below a package, by their full name (``xml.etree.ElementTree``)."""
    return _name_list("python_stdlib_submodules.txt")


def node_builtin_names() -> frozenset[str]:
    """Node.js built-in module names bundled with CodeKavach (subpaths such as ``fs/promises``)."""
    return _name_list("node_builtins.txt")


def ruby_stdlib_names() -> frozenset[str]:
    """Ruby standard-library and default-gem names (the first element of a ``require`` path)."""
    return _name_list("ruby_stdlib.txt")


def php_builtin_names() -> frozenset[str]:
    """PHP built-in functions, classes, interfaces and traits, lower-cased."""
    return _name_list("php_builtins.txt")


def c_header_names() -> frozenset[str]:
    """C standard and POSIX headers as written between ``<`` and ``>``."""
    return _name_list("c_headers.txt")


def cpp_header_names() -> frozenset[str]:
    """C++ standard-library headers as written between ``<`` and ``>``."""
    return _name_list("cpp_headers.txt")


def _strip_jsonc(text: str) -> str:
    """Remove ``//`` and ``/* */`` comments and trailing commas, leaving strings untouched."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(char)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _read_json(path: Path) -> dict[str, object]:
    """A JSON object from ``path``, or ``{}`` if it is missing, too large or malformed."""
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            return {}
        data = json.loads(_strip_jsonc(path.read_text(encoding="utf-8-sig")))
    except (OSError, ValueError, RecursionError):  # nested too deeply to be a configuration
        return {}
    return data if isinstance(data, dict) else {}


def _pattern(text: str) -> re.Pattern[str]:
    return re.compile("^" + ".*".join(re.escape(part) for part in text.split("*")) + "$")


class _JsConfig(NamedTuple):
    patterns: tuple[re.Pattern[str], ...]
    base_url: Path | None


def _contained(root: Path, relative: str) -> Path | None:
    try:
        resolved = (root / relative).resolve()
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    return resolved


def _load_js_config(root: Path) -> _JsConfig:
    patterns: list[re.Pattern[str]] = []
    base_url: Path | None = None
    for name in ("tsconfig.json", "jsconfig.json"):
        options = _read_json(root / name).get("compilerOptions")
        if not isinstance(options, dict):
            continue
        paths = options.get("paths")
        if isinstance(paths, dict):
            patterns.extend(_pattern(key) for key in paths if isinstance(key, str))
        base = options.get("baseUrl")
        if isinstance(base, str) and base_url is None:
            base_url = _contained(root, base)
    imports = _read_json(root / "package.json").get("imports")
    if isinstance(imports, dict):
        patterns.extend(_pattern(key) for key in imports if isinstance(key, str))
    return _JsConfig(tuple(patterns), base_url)


class PathAliases(NamedTuple):
    """The module aliases one JavaScript or TypeScript configuration declares.

    ``folder`` is the directory of the configuration and ``base`` its ``baseUrl``, both relative
    to the project root. ``paths`` maps a pattern with at most one ``*`` to its targets, which are
    paths relative to the project root.
    """

    folder: str
    base: str | None
    paths: tuple[tuple[str, tuple[str, ...]], ...]

    def candidates(self, module: str) -> list[str]:
        """The project paths ``module`` can stand for, without a suffix, the closest match first."""
        found: list[tuple[int, str]] = []
        for pattern, targets in self.paths:
            prefix, star, suffix = pattern.partition("*")
            if star:
                if len(module) < len(prefix) + len(suffix):
                    continue
                if not (module.startswith(prefix) and module.endswith(suffix)):
                    continue
                middle = module[len(prefix) : len(module) - len(suffix)]
            elif module != pattern:
                continue
            else:
                middle = ""
            found.extend((-len(prefix), target.replace("*", middle, 1)) for target in targets)
        ordered = [target for _, target in sorted(found, key=lambda item: item[0])]
        if self.base is not None:
            ordered.append(f"{self.base}/{module}" if self.base else module)
        return ordered


def _inside(folder: str, relative: str) -> str | None:
    """``relative`` to ``folder`` as a project path, or ``None`` when it leaves the project."""
    joined = posixpath.normpath(posixpath.join(folder or ".", relative))
    if joined.startswith(("..", "/")):
        return None
    return "" if joined == "." else joined


class _CompilerOptions(NamedTuple):
    """The two module options of a configuration, each with the folder it is relative to."""

    base: tuple[str, str] | None = None
    paths: tuple[Mapping[object, object], str] | None = None

    def aliases(self) -> tuple[str | None, tuple[tuple[str, tuple[str, ...]], ...]]:
        """The ``baseUrl`` and the targets of ``paths`` as paths of the project."""
        base = _inside(self.base[1], self.base[0]) if self.base is not None else None
        if self.paths is None:
            return base, ()
        mapping, folder = self.paths
        return base, _alias_targets(mapping, folder if base is None else base)


def _strings(value: object) -> list[str]:
    options = value if isinstance(value, list) else [value]
    return [item for item in options if isinstance(item, str)]


def _compiler_options(root: Path, config: str, depth: int = 0) -> _CompilerOptions:
    """The ``baseUrl`` and ``paths`` of ``config``, each inherited from ``extends`` when absent."""
    folder = posixpath.dirname(config)
    target = _contained(root, config)
    document = _read_json(target) if target is not None else {}
    options = document.get("compilerOptions")
    declared = options if isinstance(options, dict) else {}
    base, paths = declared.get("baseUrl"), declared.get("paths")
    found = _CompilerOptions(
        (base, folder) if isinstance(base, str) else None,
        (paths, folder) if isinstance(paths, dict) else None,
    )
    if depth >= MAX_EXTENDS:
        return found
    for extends in reversed(_strings(document.get("extends"))[:MAX_EXTENDS]):  # the last one wins
        if found.base is not None and found.paths is not None:
            break
        if not extends.startswith("."):
            continue
        parent = _inside(folder, extends if extends.endswith(".json") else f"{extends}.json")
        if parent is not None:
            inherited = _compiler_options(root, parent, depth + 1)
            found = _CompilerOptions(found.base or inherited.base, found.paths or inherited.paths)
    return found


def _referenced(root: Path, config: str) -> list[str]:
    """The configurations a ``tsconfig.json`` splits itself into with ``references``."""
    target = _contained(root, config)
    listed = _read_json(target).get("references") if target is not None else None
    found: list[str] = []
    for item in listed[:MAX_REFERENCES] if isinstance(listed, list) else []:
        path = item.get("path") if isinstance(item, dict) else None
        inside = _inside(posixpath.dirname(config), path) if isinstance(path, str) else None
        if inside and inside.endswith(".json"):  # a folder is a project of its own
            found.append(inside)
    return found


def load_path_aliases(root: Path, paths: Iterable[str]) -> tuple[PathAliases, ...]:
    """The aliases that apply to the project files ``paths``, the deepest folder first.

    ``tsconfig.json`` and ``jsconfig.json`` give ``baseUrl`` and ``paths``, ``package.json`` its
    ``imports`` map. The configurations a ``tsconfig.json`` lists in ``references`` count for its
    folder, and a package of the same repository is found by its ``name``. The files are untrusted
    data: read with the size cap, parsed as JSON and never followed outside the project.
    """
    folders = {""}
    for path in paths:
        folder = posixpath.dirname(path)
        while folder and folder not in folders:
            folders.add(folder)
            folder = posixpath.dirname(folder)
    found: list[PathAliases] = []
    packages: list[tuple[str, tuple[str, ...]]] = []
    for folder in sorted(folders, key=lambda item: (-item.count("/") - bool(item), item)):
        prefix = f"{folder}/" if folder else ""
        for name in ("tsconfig.json", "jsconfig.json"):
            for config in (f"{prefix}{name}", *_referenced(root, f"{prefix}{name}")):
                base, entries = _compiler_options(root, config).aliases()
                if entries or base is not None:
                    found.append(PathAliases(folder, base, entries))
        package = _contained(root, f"{prefix}package.json")
        manifest = _read_json(package) if package is not None else {}
        imports = manifest.get("imports")
        if isinstance(imports, dict):
            entries = _alias_targets(imports, folder)
            if entries:
                found.append(PathAliases(folder, None, entries))
        if folder:
            packages.extend(_package_targets(manifest, folder))
    if packages:
        found.append(PathAliases("", None, tuple(packages)))
    return tuple(found)


def _package_targets(
    manifest: Mapping[str, object], folder: str
) -> list[tuple[str, tuple[str, ...]]]:
    """What a workspace package is imported as: its name for its entry file, and files below it.

    The entry file of a TypeScript package is usually compiled, so ``src/index`` and ``index`` are
    tried after the files the manifest names.
    """
    name = manifest.get("name")
    if not isinstance(name, str) or not name or "*" in name:
        return []
    exports = manifest.get("exports")
    whole = exports.get(".") if isinstance(exports, dict) and "." in exports else exports
    entry = list(whole.values()) if isinstance(whole, dict) else [whole]
    named = [*entry, *(manifest.get(field) for field in ("source", "main", "module", "types"))]
    files = [_inside(folder, item) for item in named if isinstance(item, str)]
    files += [f"{folder}/src/index", f"{folder}/index"]
    targets = tuple(dict.fromkeys(item for item in files if item))
    return [(name, targets), (f"{name}/*", (f"{folder}/*", f"{folder}/src/*"))]


def _alias_targets(
    mapping: Mapping[object, object], folder: str
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Each pattern with its targets as project paths; targets outside the project are dropped."""
    entries: list[tuple[str, tuple[str, ...]]] = []
    for pattern, value in islice(mapping.items(), MAX_ALIASES):
        options = value if isinstance(value, list) else [value]
        if isinstance(value, dict):  # conditional imports: { "default": "./src/x.js" }
            options = list(value.values())
        targets = [_inside(folder, item) for item in options if isinstance(item, str)]
        kept = tuple(target for target in targets if target)
        if isinstance(pattern, str) and kept:
            entries.append((pattern, kept))
    return tuple(entries)


_RESOLVABLE: Final = frozenset(
    {
        Language.PYTHON,
        Language.JAVASCRIPT,
        Language.TYPESCRIPT,
        Language.JAVA,
        Language.GO,
        Language.KOTLIN,
        Language.CSHARP,
        Language.PHP,
        Language.RUBY,
        Language.C,
        Language.CPP,
    }
)
# The first segment of an import that is the platform's own, for the languages that classify by it.
_PLATFORM_ROOTS: Final = {
    Language.KOTLIN: frozenset({"java", "javax", "kotlin", "kotlinx", "android", "androidx"}),
    Language.CSHARP: frozenset({"System", "Microsoft", "Windows"}),
}
_JAVA_NAME: Final = re.compile(r"[^\W\d]\w*(\.[^\W\d]\w*)*")
_JAVA_PLATFORM: Final = frozenset({"java", "javax", "jdk"})
_JAVA_ROOTS: Final = ("", "src/main/java", "src/test/java", "src", "app/src/main/java")
_GO_PATH: Final = re.compile(r"[\w.~+-]+(/[\w.~+-]+)*|\.{1,2}(/[\w.~+-]+)*")
_GO_MODULE_LINE: Final = re.compile(r"^module\s+(\S+)\s*$", re.MULTILINE)


_KOTLIN_ROOTS: Final = (
    "",
    "src/main/kotlin",
    "src/test/kotlin",
    "src/main/java",
    "src",
    "app/src/main/kotlin",
    "app/src/main/java",
)
_PHP_NAME: Final = re.compile(r"\\?[^\W\d]\w*(\\[^\W\d]\w*)*")
_PHP_NAMESPACE: Final = re.compile(
    r"\bnamespace\s{1,20}([^\W\d]\w{0,200}(?:\\[^\W\d]\w{0,200}){0,20})\s{0,20}[;{]", re.IGNORECASE
)
_RUBY_PATH: Final = re.compile(r"[\w.~+-]+(/[\w.~+-]+)*")
_HEADER_PATH: Final = re.compile(r"[\w.~+-]+(/[\w.~+-]+)*")
_CPP_NAME: Final = re.compile(r"(::)?[^\W\d]\w*(::[^\W\d]\w*)*")
_RUBY_ROOTS: Final = ("", "lib", "app", "app/lib")
_C_ROOTS: Final = ("", "include", "src", "inc")
_GEM_LINE: Final = re.compile(r"""^[ \t]*gem[ \t(]+["']([\w.-]+)["']""", re.MULTILINE)
_LOCK_SPEC: Final = re.compile(r"^ {4}([\w.-]+) \(", re.MULTILINE)
_CSPROJ_TAG: Final = re.compile(r"<(RootNamespace|AssemblyName)>\s*([\w.]+)\s*</\1>")
MAX_PROJECT_FILES: Final = 64
MAX_PROJECT_DEPTH: Final = 4


def _read_capped(path: Path) -> str | None:
    """The text of ``path`` if it exists and is within the size cap; never follows it outside."""
    try:
        if not path.is_file() or path.stat().st_size > MAX_CONFIG_BYTES:
            return None
        return path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None


def _psr4_prefixes(section: object) -> set[str]:
    """The namespace prefixes of an ``autoload`` or ``autoload-dev`` block, without backslashes."""
    if not isinstance(section, dict):
        return set()
    psr4 = section.get("psr-4")
    if not isinstance(psr4, dict):
        return set()
    return {key.strip("\\") for key in psr4 if isinstance(key, str) and key.strip("\\")}


class _ComposerFacts(NamedTuple):
    internal: frozenset[str]
    third_party: frozenset[str]


def _read_composer(root: Path) -> _ComposerFacts:
    """PSR-4 prefixes of the project (``composer.json``) and of its locked dependencies.

    Both files are untrusted data: read with the size cap, parsed as JSON, unknown fields ignored,
    never executed. ``composer.lock`` lists each installed package's own ``autoload`` block, which
    names the namespaces that package provides.
    """
    own = _read_json(root / "composer.json")
    internal = _psr4_prefixes(own.get("autoload")) | _psr4_prefixes(own.get("autoload-dev"))
    third: set[str] = set()
    lock = _read_json(root / "composer.lock")
    for key in ("packages", "packages-dev"):
        packages = lock.get(key)
        if isinstance(packages, list):
            for package in packages:
                if isinstance(package, dict):
                    third |= _psr4_prefixes(package.get("autoload"))
    return _ComposerFacts(frozenset(internal), frozenset(third - internal))


def _read_gems(root: Path) -> frozenset[str]:
    """Gem names declared in ``Gemfile`` and resolved in ``Gemfile.lock``; never evaluated."""
    names: set[str] = set()
    gemfile = _read_capped(root / "Gemfile")
    if gemfile is not None:
        names.update(match.group(1) for match in _GEM_LINE.finditer(gemfile))
    lock = _read_capped(root / "Gemfile.lock")
    if lock is not None:
        names.update(match.group(1) for match in _LOCK_SPEC.finditer(lock))
    return frozenset(names)


def _csproj_files(root: Path) -> list[Path]:
    """``*.csproj`` files under ``root``, breadth first, bounded in depth and count."""
    found: list[Path] = []
    level = [root]
    for _ in range(MAX_PROJECT_DEPTH):
        following: list[Path] = []
        for directory in level:
            try:
                entries = sorted(directory.iterdir())
            except OSError:
                continue
            for entry in entries:
                if entry.is_symlink():
                    continue
                if entry.suffix == ".csproj" and entry.is_file():
                    found.append(entry)
                    if len(found) >= MAX_PROJECT_FILES:
                        return found
                elif entry.is_dir() and not entry.name.startswith((".", "bin", "obj")):
                    following.append(entry)
        level = following
    return found


def _read_csproj_namespaces(root: Path) -> frozenset[str]:
    """Root namespaces the project's ``*.csproj`` files declare, or imply by their file names.

    A project file is untrusted: read with the size cap and matched by a regular expression, so no
    XML parser resolves entities or external references.
    """
    names: set[str] = set()
    for path in _csproj_files(root):
        names.add(path.stem.split(".", 1)[0])
        text = _read_capped(path)
        if text is not None:
            names.update(match.group(2).split(".", 1)[0] for match in _CSPROJ_TAG.finditer(text))
    names.discard("")
    return frozenset(names)


def _read_go_module(root: Path) -> str | None:
    """The ``module`` path of ``root/go.mod``; the file is untrusted data and never executed."""
    try:
        with (root / "go.mod").open("rb") as handle:
            head = handle.read(MAX_CONFIG_BYTES)
    except OSError:
        return None
    match = _GO_MODULE_LINE.search(head.decode("utf-8", errors="replace"))
    if match is None:
        return None
    return match.group(1).strip('"')


def php_namespaces(text: str) -> frozenset[str]:
    """The namespaces that PHP source declares, as written.

    Read from the text, because it is asked for every file of a scan. A declaration inside a
    comment counts too: a namespace wrongly taken for the project's own is only renamed.
    """
    return frozenset(_PHP_NAMESPACE.findall(text))


class DefaultImportResolver:
    """Classifies module strings for one language by the rules in the E07-04 issue.

    ``internal_names`` adds top-level names the caller already knows are the project's own (the
    stage passes the top-level directories and modules of the scanned files), which keeps a
    monorepo package that is not directly under ``project_root`` from being treated as a
    dependency. For PHP a name may be a whole namespace (see
    :func:`php_namespaces`); it covers itself and everything below it.
    """

    def __init__(self, language: Language, *, internal_names: Iterable[str] = ()) -> None:
        if language not in _RESOLVABLE:
            raise UnsupportedLanguage(language)
        self.language = language
        self._internal_names = frozenset(internal_names)
        self._namespaces = frozenset(n.lower() for n in self._internal_names if "\\" in n)
        self._config: dict[Path, _JsConfig] = {}
        self._on_disk: dict[tuple[Path, str], bool] = {}
        self._go_modules: dict[Path, str | None] = {}
        self._composer: dict[Path, _ComposerFacts] = {}
        self._gems: dict[Path, frozenset[str]] = {}
        self._csproj: dict[Path, frozenset[str]] = {}

    def classify(self, module: str, *, project_root: Path) -> Origin:
        """``internal``, ``third_party`` or ``stdlib`` for ``module``; never raises."""
        return self.classify_detailed(module, project_root=project_root).origin

    def classify_detailed(  # noqa: PLR0911 - one return per language
        self, module: str, *, project_root: Path
    ) -> Classification:
        """Like :meth:`classify`, saying whether the answer was a conservative guess."""
        text = module.strip()
        if not text or len(text) > MAX_MODULE_LENGTH or any(ord(c) < 32 for c in text):
            return Classification("internal", True)
        try:
            if self.language is Language.PYTHON:
                return self._python(text, project_root)
            if self.language is Language.JAVA:
                return self._java(text, project_root)
            if self.language is Language.GO:
                return self._go(text, project_root)
            if self.language is Language.KOTLIN:
                return self._kotlin(text, project_root)
            if self.language is Language.CSHARP:
                return self._csharp(text, project_root)
            if self.language is Language.PHP:
                return self._php(text, project_root)
            if self.language is Language.RUBY:
                return self._ruby(text, project_root)
            if self.language in (Language.C, Language.CPP):
                return self._c_family(text, project_root)
            return self._javascript(text, project_root)
        except (OSError, ValueError):
            return Classification("internal", True)

    def _exists(self, root: Path, relative: str) -> bool:
        key = (root, relative)
        if key not in self._on_disk:
            target = _contained(root, relative)
            self._on_disk[key] = target is not None and (
                target.is_dir() or target.with_name(target.name + ".py").is_file()
            )
        return self._on_disk[key]

    def _python(self, text: str, root: Path) -> Classification:
        if _PY_MODULE.fullmatch(text) is None:
            return Classification("internal", True)
        if text.startswith("."):
            return Classification("internal", False)
        top = text.split(".", 1)[0]
        if top in self._internal_names or any(
            self._exists(root / base if base else root, top) for base in _PYTHON_ROOTS
        ):
            return Classification("internal", False)
        if top in python_stdlib_names():
            return Classification("stdlib", False)
        return Classification("third_party", False)

    def _java(self, text: str, root: Path) -> Classification:
        """Classify a Java package: the platform, a project source root, or a dependency."""
        if _JAVA_NAME.fullmatch(text) is None:
            return Classification("internal", True)
        top = text.split(".", 1)[0]
        if top in _JAVA_PLATFORM:
            return Classification("stdlib", False)
        if top in self._internal_names or any(
            self._dir_exists(root, base, text.replace(".", "/")) for base in _JAVA_ROOTS
        ):
            return Classification("internal", False)
        return Classification("third_party", False)

    def _kotlin(self, text: str, root: Path) -> Classification:
        """Kotlin: ``kotlin``, ``kotlinx`` and the Java platform, a source root, or a dependency."""
        if _JAVA_NAME.fullmatch(text) is None:
            return Classification("internal", True)
        top = text.split(".", 1)[0]
        if top in _PLATFORM_ROOTS[Language.KOTLIN] or top in _JAVA_PLATFORM:
            return Classification("stdlib", False)
        if top in self._internal_names or any(
            self._dir_exists(root, base, text.replace(".", "/")) for base in _KOTLIN_ROOTS
        ):
            return Classification("internal", False)
        return Classification("third_party", False)

    def _csharp(self, text: str, root: Path) -> Classification:
        """C#: ``System`` and the platform, a namespace of a ``*.csproj``, or a dependency."""
        if _JAVA_NAME.fullmatch(text) is None:
            return Classification("internal", True)
        top = text.split(".", 1)[0]
        if top in _PLATFORM_ROOTS[Language.CSHARP]:
            return Classification("stdlib", False)
        if root not in self._csproj:
            self._csproj[root] = _read_csproj_namespaces(root)
        if top in self._internal_names or top in self._csproj[root]:
            return Classification("internal", False)
        return Classification("third_party", False)

    def _php(self, text: str, root: Path) -> Classification:  # noqa: PLR0911 - one per rule
        """PHP: a ``use`` namespace by PSR-4 roots and built-in names; an include path by place."""
        if "/" in text or text.endswith(".php") or text.startswith("."):
            if text.startswith("vendor/"):
                return Classification("third_party", False)
            if text.startswith("/") or ".." in text.split("/"):
                return Classification("internal", True)  # outside what we can check: stay safe
            return Classification("internal", False)
        if _PHP_NAME.fullmatch(text) is None:
            return Classification("internal", True)
        name = text.lstrip("\\")
        parts = name.lower().split("\\")  # PHP compares namespaces without regard to case
        if any("\\".join(parts[:n]) in self._namespaces for n in range(2, len(parts) + 1)):
            return Classification("internal", False)
        if root not in self._composer:
            self._composer[root] = _read_composer(root)
        facts = self._composer[root]
        if any(name == p or name.startswith(p + "\\") for p in facts.internal):
            return Classification("internal", False)
        if any(name == p or name.startswith(p + "\\") for p in facts.third_party):
            return Classification("third_party", False)
        if "\\" not in name and name.lower() in php_builtin_names():
            return Classification("stdlib", False)
        if name.split("\\", 1)[0] in self._internal_names:
            return Classification("internal", False)
        return Classification("internal", True)  # no manifest names it: the safe direction

    def _ruby(self, text: str, root: Path) -> Classification:
        """Ruby: relative paths, the standard library, Gemfile gems, or a file of the project."""
        if text.startswith(("./", "../", "/")):
            return Classification("internal", False)
        if _RUBY_PATH.fullmatch(text) is None:
            return Classification("internal", True)
        first = text.split("/", 1)[0]
        if root not in self._gems:
            self._gems[root] = _read_gems(root)
        if first in self._internal_names or any(
            self._file_exists(root, base, f"{text}.rb") or self._dir_exists(root, base, first)
            for base in _RUBY_ROOTS
            if base
        ):
            return Classification("internal", False)
        if first in self._gems[root] or first.replace("_", "-") in self._gems[root]:
            return Classification("third_party", False)
        if first in ruby_stdlib_names():
            return Classification("stdlib", False)
        return Classification("internal", True)

    def _c_family(self, text: str, root: Path) -> Classification:  # noqa: PLR0911 - one per rule
        """C and C++: ``<...>`` headers by the bundled lists, quoted headers, and namespaces."""
        if text.startswith("<") and text.endswith(">"):
            header = text[1:-1].strip()
            if _HEADER_PATH.fullmatch(header) is None:
                return Classification("internal", True)
            known = c_header_names()
            if self.language is Language.CPP:
                known = known | cpp_header_names()
            if header in known:
                return Classification("stdlib", False)
            if any(self._file_exists(root, base, header) for base in _C_ROOTS):
                return Classification("internal", False)
            return Classification("third_party", False)
        if self.language is Language.CPP and _CPP_NAME.fullmatch(text) is not None:
            top = text.lstrip(":").split("::", 1)[0]
            if top == "std":
                return Classification("stdlib", False)
            if top in self._internal_names:
                return Classification("internal", False)
            return Classification("internal", True)  # a namespace no manifest names
        if _HEADER_PATH.fullmatch(text) is None or ".." in text.split("/"):
            return Classification("internal", True)
        return Classification("internal", False)  # a quoted include is the project's own

    def _file_exists(self, root: Path, base: str, relative: str) -> bool:
        key = (root, f"{base}|{relative}|f")
        if key not in self._on_disk:
            target = _contained(root, f"{base}/{relative}" if base else relative)
            self._on_disk[key] = target is not None and target.is_file()
        return self._on_disk[key]

    def _dir_exists(self, root: Path, base: str, relative: str) -> bool:
        key = (root, f"{base}|{relative}")
        if key not in self._on_disk:
            target = _contained(root, f"{base}/{relative}" if base else relative)
            self._on_disk[key] = target is not None and target.is_dir()
        return self._on_disk[key]

    def _go(self, text: str, root: Path) -> Classification:
        """Classify a Go import path: standard library, the go.mod module, or a dependency."""
        if _GO_PATH.fullmatch(text) is None:
            return Classification("internal", True)
        if text.startswith("."):
            return Classification("internal", False)
        first = text.split("/", 1)[0]
        module = self._go_module(root)
        if module and (text == module or text.startswith(module + "/")):
            return Classification("internal", False)
        if first in self._internal_names:
            return Classification("internal", False)
        if "." not in first:
            return Classification("stdlib", False)
        return Classification("third_party", False)

    def _go_module(self, root: Path) -> str | None:
        """The module path of ``go.mod``: read with a size cap, the ``module`` line only."""
        if root not in self._go_modules:
            self._go_modules[root] = _read_go_module(root)
        return self._go_modules[root]

    def _js_config(self, root: Path) -> _JsConfig:
        if root not in self._config:
            self._config[root] = _load_js_config(root)
        return self._config[root]

    def _javascript(self, text: str, root: Path) -> Classification:
        if text.startswith((".", "/", "#")):
            return Classification("internal", False)
        if text.startswith("node:") or text in node_builtin_names():
            return Classification("stdlib", False)
        if _JS_SPECIFIER.fullmatch(text) is None:
            return Classification("internal", True)
        config = self._js_config(root)
        first = text.split("/", 1)[0]
        if first in self._internal_names or any(p.match(text) for p in config.patterns):
            return Classification("internal", False)
        if config.base_url is not None and self._under_base(config.base_url, first):
            return Classification("internal", False)
        return Classification("third_party", False)

    def _under_base(self, base: Path, first: str) -> bool:
        key = (base, first)
        if key not in self._on_disk:
            self._on_disk[key] = (base / first).is_dir() or any(
                (base / f"{first}{suffix}").is_file() for suffix in _JS_SUFFIXES
            )
        return self._on_disk[key]


# --- attaching the result to a symbol table ------------------------------------------------


def attach_imports(
    table: "SymbolTable",
    parsed: ParsedFile,
    resolver: ImportResolver,
    *,
    project_root: Path,
) -> "SymbolTable":
    """A copy of ``table`` whose ``imports`` hold every import of ``parsed``, classified.

    Raises:
        UnsupportedLanguage: ``parsed.language`` has no import rules.
    """
    raws = extract_imports(parsed)
    line_index = parsed.line_index
    if not raws or line_index is None:
        return table
    scope_by_start = {
        (s.location.start_line, s.location.start_col or 0): s.scope_id for s in table.symbols
    }
    detailed = resolver.classify_detailed if isinstance(resolver, DefaultImportResolver) else None
    locations = line_index.locations(parsed.path, [(raw.start, raw.end) for raw in raws])
    refs: list[ImportRef] = []
    for raw, location in zip(raws, locations, strict=True):
        if detailed is not None:
            verdict = detailed(raw.module, project_root=project_root)
        else:
            verdict = Classification(
                resolver.classify(raw.module, project_root=project_root), False
            )
        scope = 0
        if raw.bound_start is not None:
            scope = max(scope_by_start.get(line_index.position(raw.bound_start), 0), 0)
        refs.append(
            ImportRef(
                module=raw.module,
                origin=verdict.origin,
                alias=raw.alias,
                location=location,
                imported=raw.imported,
                bound=raw.bound,
                scope_id=scope,
                conservative=verdict.conservative,
            )
        )
    return table.model_copy(update={"imports": tuple(refs)})


_SCRIPT_EXTENSIONS: Final = (".d.ts", ".tsx", ".ts", ".jsx", ".js", ".mjs", ".cjs", ".mts", ".cts")


def module_path(module: str) -> str:
    """The path tail a module name stands for, without extension.

    A Python module (``a.b``, ``..pkg``) becomes ``a/b`` or ``pkg``. A script module that is a
    path (``./util``, ``../lib/util.js``) loses its leading dots and slashes and its extension, so
    both kinds can be compared with the path of a file.
    """
    if "/" not in module:
        return module.lstrip(".\\").replace("\\", "/").replace(".", "/")
    tail = module.lstrip("./")
    for extension in _SCRIPT_EXTENSIONS:
        if tail.endswith(extension):
            return tail[: -len(extension)]
    return tail


def is_module_file(path: str, module: str) -> bool:
    """Whether ``path`` (with its extension) is the file of ``module`` (a ``module_path``)."""
    stem = path.rsplit(".", 1)[0]
    return stem == module or stem.endswith("/" + module)


__all__ = [
    "Classification",
    "DefaultImportResolver",
    "ImportRef",
    "ImportResolver",
    "Origin",
    "PathAliases",
    "RawImport",
    "UnsupportedLanguage",
    "attach_imports",
    "c_header_names",
    "cpp_header_names",
    "extract_imports",
    "is_module_file",
    "load_path_aliases",
    "module_path",
    "node_builtin_names",
    "php_builtin_names",
    "php_namespaces",
    "platform_namespaces",
    "platform_roots",
    "python_api_names",
    "python_stdlib_names",
    "python_stdlib_submodules",
    "ruby_stdlib_names",
]
