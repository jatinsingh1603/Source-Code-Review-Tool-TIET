"""What Java, Go and C# code states about a name: its declared type and its one constant value.

Owning epic: E16. These languages write the type of a parameter or a variable next to its name, so
a pattern rule can tell the ``String`` a caller sends from the ``long`` that cannot hold a quote and
from the ``Connection`` the program made itself. Everything here is syntax, as in ``syntax.py``:
no import is resolved and no value is followed further than one assignment.
"""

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
     "String.Format"}
)  # fmt: skip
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
    if body is None or body.type not in {"class_body", "interface_body", "enum_body"}:
        return
    for member in body.named_children:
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
        written = _text(call.child_by_field_name("function"))
    return (values[0], values[1:]) if values and written in _FORMATTERS else None
