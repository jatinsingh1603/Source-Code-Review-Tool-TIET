"""What Java, Go and C# code states about a name: its declared type and its one constant value.

Owning epic: E16. These languages write the type of a parameter or a variable next to its name, so
a pattern rule can tell the ``String`` a caller sends from the ``long`` that cannot hold a quote and
from the ``Connection`` the program made itself. Everything here is syntax, as in ``syntax.py``:
no import is resolved and no value is followed further than one assignment.
"""

import re
from collections.abc import Iterator
from typing import Final

from tree_sitter import Node

HARMLESS_TYPES: Final = frozenset(
    {
        # numbers, booleans, identifiers and dates, which cannot carry a quote or a separator
        "byte", "short", "int", "long", "float", "double", "boolean", "bool", "char", "decimal",
        "uint", "ulong", "ushort", "sbyte", "rune", "uintptr",
        "int8", "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64",
        "float32", "float64",
        "Byte", "Short", "Integer", "Long", "Float", "Double", "Boolean", "Character",
        "BigInteger", "BigDecimal", "UUID", "Guid", "DateTime", "DateTimeOffset", "TimeSpan",
        "LocalDate", "LocalDateTime", "LocalTime", "Instant", "Duration", "Time",
        # objects the program or its framework makes, never the text a caller sends
        "Connection", "Statement", "PreparedStatement", "DataSource", "EntityManager",
        "JdbcTemplate", "HttpServletResponse", "ServletResponse", "Context", "ResponseWriter",
        "DB", "Tx", "Conn", "Logger", "Class", "Locale", "error", "CancellationToken",
        "SqlConnection", "SqlTransaction", "IDbConnection",
    }
)  # fmt: skip
REQUEST_CONTEXTS: Final = frozenset({"gin.Context", "echo.Context", "fiber.Ctx"})
"""Go types named ``Context`` that are the request, unlike ``context.Context``."""
_FORMATTERS: Final = frozenset(
    {"fmt.Sprintf", "fmt.Sprint", "fmt.Sprintln", "fmt.Errorf", "String.format", "string.Format",
     "String.Format", "sprintf", "vsprintf"}
)  # fmt: skip
_VERBS: Final = re.compile(r"%(?:%|[-+# 0,(]{0,5}(?:\d{1,4})?(?:\.\d{1,4})?([A-Za-z]))")
_INDEXED_VERB: Final = re.compile(r"%[^A-Za-z%\s]{0,10}[*\[$]")
"""A verb that takes its argument by number or its width from an argument."""
_NUMBER_VERBS: Final = frozenset("bdoxXeEfFgGtp")
"""Verbs of ``fmt`` and ``String.format`` that write a number, a boolean or a pointer."""
_CONVERSIONS: Final = frozenset(
    {
        "strconv.Itoa", "strconv.FormatInt", "strconv.FormatUint", "strconv.FormatBool",
        "strconv.FormatFloat", "len", "int", "int32", "int64", "uint", "uint32",
        "uint64", "float64",
        "Integer.parseInt", "Integer.valueOf", "Long.parseLong", "Long.valueOf",
        "Double.parseDouble", "Boolean.parseBoolean", "UUID.fromString",
        "int.Parse", "long.Parse", "Guid.Parse", "decimal.Parse", "bool.Parse", "nameof",
        "Convert.ToInt32", "Convert.ToInt64",
        "intval", "floatval", "count", "strlen", "abs", "escapeshellarg",
    }
)  # fmt: skip
"""Calls whose result is a number, a name of the program or one quoted argument."""
_BUILDERS: Final = frozenset({"StringBuilder", "StringBuffer"})
_BUILDER_CALLS: Final = frozenset({"append", "insert", "Append", "Insert", "AppendLine"})
_SCOPES: Final = frozenset({"formal_parameters", "parameter_list"})
_TYPED_PARAMETERS: Final = frozenset(
    {"formal_parameter", "spread_parameter", "parameter_declaration", "parameter",
     "variadic_parameter_declaration"}
)  # fmt: skip
_CONSTANT_BLOCKS: Final = frozenset({"const_declaration", "var_declaration"})


def _text(node: Node | None) -> str:
    return "" if node is None else (node.text or b"").decode("utf-8", errors="replace")


def is_harmless(annotation: str) -> bool:
    """Whether a value of the declared type ``annotation`` cannot be text from outside."""
    written = annotation.strip().lstrip("*&").removesuffix("?").strip()
    if written in REQUEST_CONTEXTS:
        return False
    return written.partition("<")[0].rsplit(".", 1)[-1] in HARMLESS_TYPES


PHP_PARAMETERS: Final = frozenset({"simple_parameter", "property_promotion_parameter"})


def text_of_type(declaration: Node) -> str:
    """The type written in ``declaration``, or an empty string."""
    return _text(declaration.child_by_field_name("type"))


def typed_parameters(holder: Node) -> dict[str, str] | None:
    """Parameter names to declared types of a Java, Go or C# function, else ``None``.

    ``None`` means the list is written in another language, which ``syntax.py`` reads itself.
    """
    if holder.type not in _SCOPES:
        return None
    found: dict[str, str] = {}
    typed = False
    for child in holder.named_children:
        if child.type not in _TYPED_PARAMETERS:
            continue
        names = child.children_by_field_name("name")
        declared = child.child_by_field_name("type")
        if child.type == "spread_parameter":  # Java ``String... values`` has no field names
            declarator = next((c for c in child.named_children if c.type == "variable_declarator"),
                              None)  # fmt: skip
            names = [] if declarator is None else declarator.children_by_field_name("name")
            declared = next((c for c in child.named_children if c.type.endswith("type")
                             or c.type == "type_identifier"), None)  # fmt: skip
        for name in names if declared is not None else ():
            typed = True
            found[_text(name)] = _text(declared)
    return found if typed else None


def literal_parameters(function: Node) -> dict[str, str]:
    """The typed parameters of the Go function literals written inside ``function``."""
    found: dict[str, str] = {}
    if function.type not in {"function_declaration", "method_declaration"}:
        return found
    stack = list(function.named_children)
    while stack:
        node = stack.pop()
        if node.type == "func_literal":
            holder = node.child_by_field_name("parameters")
            found |= (typed_parameters(holder) or {}) if holder is not None else {}
        stack.extend(node.named_children)
    return found


def declared_type(name: str, function: Node | None) -> str | None:
    """The type ``function`` declares for its parameter or local variable ``name``."""
    if function is None:
        return None
    holder = function.child_by_field_name("parameters")
    types = (typed_parameters(holder) or {}) if holder is not None else {}
    if name in types:
        return types[name]
    for child in holder.named_children if holder is not None else ():
        if child.type in PHP_PARAMETERS and _text(child.child_by_field_name("name")) == name:
            return text_of_type(child)
    stack = list(function.named_children)
    while stack:
        node = stack.pop()
        if node.type in {"local_variable_declaration", "variable_declaration", "var_spec"}:
            declared = node.child_by_field_name("type")
            holders = [node, *(c for c in node.named_children if c.type == "variable_declarator")]
            names = [_text(n) for h in holders for n in h.children_by_field_name("name")]
            if declared is not None and name in names:
                return _text(declared)
        stack.extend(node.named_children)
    return literal_parameters(function).get(name)


def go_assignments(node: Node) -> Iterator[tuple[Node, Node]]:
    """``(target, value)`` pairs of a Go assignment, short declaration, ``var`` or ``const``.

    ``a, b := f()`` gives both names the one call.
    """
    if node.type in {"short_var_declaration", "assignment_statement"}:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        targets = left.named_children if left is not None else []
    elif node.type in {"var_spec", "const_spec"}:
        targets, right = node.children_by_field_name("name"), node.child_by_field_name("value")
    else:
        return
    values = right.named_children if right is not None else []
    if len(values) == 1:
        values = values * len(targets)
    if len(values) == len(targets):
        yield from zip(targets, values, strict=True)


def top_level_declarations(statement: Node) -> Iterator[Node]:
    """The specs of a Go ``const`` or ``var`` block and the fields of a Java class."""
    if statement.type in _CONSTANT_BLOCKS:
        stack = list(statement.named_children)
        while stack:
            node = stack.pop()
            if node.type in {"var_spec", "const_spec"}:
                yield node
            else:
                stack.extend(node.named_children)
        return
    body = statement.child_by_field_name("body")
    if body is None or body.type not in {
        "class_body",
        "interface_body",
        "enum_body",
        "declaration_list",
    }:
        return
    if statement.type in {"namespace_declaration", "file_scoped_namespace_declaration"}:
        for inner in body.named_children:
            yield from top_level_declarations(inner)
        return
    for member in body.named_children:
        if member.type == "field_declaration":
            for held in member.named_children:  # C# wraps the names in a variable_declaration
                if held.type == "variable_declaration":
                    yield from (c for c in held.named_children if c.type == "variable_declarator")
        if member.type in {"field_declaration", "constant_declaration"}:
            yield from member.children_by_field_name("declarator")


def formatted(call: Node) -> tuple[Node | None, list[Node]] | None:
    """The format and the arguments of a formatting call, or ``None`` for any other call.

    ``fmt.Sprintf(f, x)``, ``String.format(f, x)``, ``string.Format(f, x)`` and ``f.formatted(x)``.
    """
    arguments = call.child_by_field_name("arguments")
    listed = arguments.named_children if arguments is not None else []
    values = [
        c.named_children[-1] if c.type == "argument" and c.named_children else c
        for c in listed
        if c.type != "comment"
    ]
    if call.type == "method_invocation":
        owner, name = call.child_by_field_name("object"), _text(call.child_by_field_name("name"))
        if name == "formatted":
            return owner, values
        written = f"{_text(owner)}.{name}"
    else:
        written = _text(call.child_by_field_name("function")).removeprefix("\\")
    if not values or written not in _FORMATTERS:
        return None
    return values[0], _text_arguments(_text(values[0]), values[1:])


def _text_arguments(template: str, arguments: list[Node]) -> list[Node]:
    """The ``arguments`` a format writes as text; all of them unless every one has its own verb."""
    if _INDEXED_VERB.search(template):
        return arguments
    verbs = [found for found in _VERBS.findall(template) if found and found != "n"]
    if len(verbs) != len(arguments):
        return arguments
    pairs = zip(verbs, arguments, strict=True)
    return [argument for verb, argument in pairs if verb not in _NUMBER_VERBS]


def is_converted(node: Node) -> bool:
    """Whether ``node`` turns its operand into a number, or is the name of a constant."""
    if node.type == "cast_expression":  # ``(int) id``
        return is_harmless(_text(node.child_by_field_name("type")))
    if node.type == "class_constant_access_expression":  # PHP ``self::TABLE``
        return True
    if node.type == "type_conversion_expression":
        return is_harmless(_text(node.child_by_field_name("type")))
    if node.type == "method_invocation":
        name = _text(node.child_by_field_name("name"))
        return f"{_text(node.child_by_field_name('object'))}.{name}" in _CONVERSIONS
    function = node.child_by_field_name("function")
    return function is not None and _text(function).lstrip("\\") in _CONVERSIONS


def _called(node: Node) -> tuple[Node | None, str, list[Node]] | None:
    """Receiver, method name and arguments of a Java or C# method call."""
    if node.type == "method_invocation":
        owner, name = node.child_by_field_name("object"), node.child_by_field_name("name")
    elif node.type == "invocation_expression":
        member = node.child_by_field_name("function")
        if member is None or member.type != "member_access_expression":
            return None
        owner, name = member.child_by_field_name("expression"), member.child_by_field_name("name")
    else:
        return None
    return owner, _text(name), arguments_of(node)


def arguments_of(call: Node) -> list[Node]:
    """The argument expressions of a Java, Go, C# or PHP call, without comments."""
    holder = call.child_by_field_name("arguments")
    listed = [] if holder is None else holder.named_children
    return [
        item.named_children[-1] if item.type == "argument" and item.named_children else item
        for item in listed
        if not item.is_extra
    ]


def _chained(node: Node) -> tuple[Node, list[Node]]:
    """The start of ``start.append(a).append(b)`` and what the calls append."""
    added: list[Node] = []
    call = _called(node)
    while call is not None and call[1] in _BUILDER_CALLS and call[0] is not None:
        added.extend(call[2])
        node = call[0]
        call = _called(node)
    return node, added


_METHOD_CALLS: Final = frozenset({"method_invocation", "invocation_expression"})


def _is_receiver(node: Node) -> bool:
    """Whether a further method is called on the result of the call ``node``."""
    parent = node.parent
    if parent is None:
        return False
    if parent.type == "member_access_expression":  # C#
        return True
    return parent.type == "method_invocation" and parent.child_by_field_name("object") == node


def builder_parts(call: Node, function: Node | None) -> list[Node] | None:
    """What went into the ``StringBuilder`` whose ``toString()`` is ``call``, else ``None``."""
    made = _called(call)
    if made is None or made[1] not in {"toString", "ToString"} or made[0] is None:
        return None
    start, parts = _chained(made[0])
    if start.type == "object_creation_expression":
        if _text(start.child_by_field_name("type")).rsplit(".", 1)[-1] not in _BUILDERS:
            return None
        return [*arguments_of(start), *parts]
    if start.type != "identifier" or function is None:
        return None
    name, found = _text(start), False
    stack = [function]
    while stack:
        node = stack.pop()
        if node.type == "object_creation_expression":
            kind = _text(node.child_by_field_name("type")).rsplit(".", 1)[-1]
            owner = node.parent
            while owner is not None and owner.type not in {"variable_declarator", "block"}:
                owner = owner.parent
            if kind in _BUILDERS and owner is not None and owner.type == "variable_declarator":
                target = owner.child_by_field_name("name")
                if _text(target) == name:
                    found = True
                    parts.extend(arguments_of(node))
        elif node.type in _METHOD_CALLS and node.start_byte < call.start_byte:
            if not _is_receiver(node):  # the outermost call of a chain stands for all of it
                root, added = _chained(node)
                if added and root.type == "identifier" and _text(root) == name:
                    parts.extend(added)
        stack.extend(node.named_children)
    return parts if found else None
