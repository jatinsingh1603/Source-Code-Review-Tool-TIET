"""Syntax helpers the native matchers share, over tree-sitter nodes.

Owning epic: E13; extended by E16, whose rule language uses the same predicates. What only Java, Go
and C# code states, the declared types, is read by ``declared.py``.

Everything here is syntactic and says so: a "request-derived" value is a name that is a parameter
of the enclosing function, a value read from ``request`` or ``req``, or a local variable assigned
from one of those. No data-flow or taint analysis happens here (that is ``analysis.taint``); the
helpers answer the small questions a matcher's explicit sink list and safe-form predicate need.
"""

import re
from collections.abc import Iterator, Mapping
from functools import lru_cache
from types import MappingProxyType
from typing import Final

from tree_sitter import Node

from codekavach.analysis.rules.declared import (
    PHP_PARAMETERS,
    arguments_of,
    builder_parts,
    declared_type,
    formatted,
    go_assignments,
    is_converted,
    is_harmless,
    literal_parameters,
    text_of_type,
    top_level_declarations,
    typed_parameters,
)

FUNCTION_TYPES: Final = frozenset(
    {
        "function_definition",
        "function_declaration",
        "function_expression",
        "generator_function_declaration",
        "generator_function",
        "arrow_function",
        "method_definition",
        "method_declaration",
        "constructor_declaration",
        "method",
        "singleton_method",
        "local_function_statement",
        "anonymous_function",
    }
)
CALL_TYPES: Final = frozenset(
    {
        "call",
        "call_expression",
        "function_call_expression",
        "member_call_expression",
        "invocation_expression",
    }
)
ASSIGNMENT_TYPES: Final = frozenset(
    {
        "assignment",
        "variable_declarator",
        "assignment_expression",
        "augmented_assignment_expression",
    }
)
IDENTIFIER_TYPES: Final = frozenset(
    {
        "identifier",
        "property_identifier",
        "shorthand_property_identifier",
        "name",
        "simple_identifier",
    }
)
REQUEST_ROOTS: Final = frozenset(
    {
        "request", "req", "flask", "ctx", "event",
        "_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES",
        "params", "cookies", "Request", "HttpContext",
    }
)  # fmt: skip
# Parameters that are never user input: the receiver, the response and the database handles.
NON_INPUT_PARAMETERS: Final = frozenset(
    {
        "self", "cls", "res", "response", "resp", "reply", "next", "conn", "connection", "cursor",
        "cur", "db", "logger", "log", "app", "router", "config", "settings",
    }
)  # fmt: skip
MAX_RESOLVE_DEPTH: Final = 4
MAX_JUDGED_PARTS: Final = 200
STRING_KINDS: Final = frozenset(
    {
        "string",
        "template_string",
        "concatenated_string",
        "encapsed_string",
        "interpolated_string_expression",
        "string_literal",
        "interpreted_string_literal",
        "raw_string_literal",
    }
)
TYPED_STRINGS: Final = frozenset(
    {"string_literal", "interpreted_string_literal", "raw_string_literal",
     "interpolated_string_expression"}
)  # fmt: skip
"""String literals of the languages that declare types, and of C and C++."""
INTERPOLATION_TYPES: Final = frozenset(
    {"interpolation", "template_substitution", "interpolated_expression"}
)
BINARY_KINDS: Final = frozenset(
    {"binary_operator", "binary_expression", "binary", "additive_expression"}
)
FORMAT_CALLS: Final = frozenset({"method_invocation", "call_expression", "invocation_expression"})
CONCAT_OPERATORS: Final = frozenset({"+", "%", "."})
ESCAPE_NAMES: Final = frozenset(
    {
        "escape", "escape_html", "escapehtml", "html_escape", "htmlescape", "sanitize",
        "sanitise", "sanitize_html", "sanitizehtml", "clean", "encodeuricomponent", "xss_clean",
        "quote", "quote_plus", "shellescape", "escapeshellarg", "escape_string", "encode_html",
    }
)  # fmt: skip
_NUMBERISH: Final = frozenset(
    {"int", "float", "str_to_int", "number", "parseint", "parsefloat", "len"}
)
_WORD: Final = re.compile(r"[A-Za-z0-9_]+")
_STATIC_LITERALS: Final = frozenset(
    {"integer", "float", "number", "true", "false", "none", "null", "undefined", "comment",
     "int_literal", "float_literal", "nil", "null_literal", "decimal_integer_literal",
     "decimal_floating_point_literal", "character_literal", "integer_literal", "real_literal",
     "boolean_literal"}
)  # fmt: skip


def text_of(node: Node) -> str:
    """The source text of ``node``."""
    return node.text.decode("utf-8", errors="replace") if node.text is not None else ""


def last_segment(name: str | None) -> str:
    """The part of a dotted name after the last dot (``cur.execute`` gives ``execute``)."""
    return "" if not name else name.rsplit(".", 1)[-1]


def dotted(node: Node | None) -> str | None:
    """The dotted name of an identifier or attribute chain, or ``None`` for anything else."""
    if node is None:
        return None
    if node.type in IDENTIFIER_TYPES:
        return text_of(node)
    if node.type in {"attribute", "member_expression"}:
        owner = dotted(node.child_by_field_name("object"))
        member = node.child_by_field_name("attribute") or node.child_by_field_name("property")
        if owner is None or member is None:
            return None
        return f"{owner}.{text_of(member)}"
    return None


def callee_name(call: Node) -> str | None:
    """The dotted callee of a call node (``subprocess.run``), or ``None``."""
    return dotted(call.child_by_field_name("function"))


def call_arguments(call: Node) -> tuple[list[Node], dict[str, Node]]:
    """The positional arguments and the keyword arguments (or options-object pairs) of a call."""
    holder = call.child_by_field_name("arguments")
    positional: list[Node] = []
    keywords: dict[str, Node] = {}
    if holder is None:
        return positional, keywords
    for child in holder.named_children:
        if child.type == "comment":
            continue
        if child.type == "keyword_argument":
            name, value = child.child_by_field_name("name"), child.child_by_field_name("value")
            if name is not None and value is not None:
                keywords[text_of(name)] = value
        elif child.type == "object":
            for pair in child.named_children:
                key, value = pair.child_by_field_name("key"), pair.child_by_field_name("value")
                if pair.type == "pair" and key is not None and value is not None:
                    keywords[text_of(key).strip("'\"")] = value
            positional.append(child)
        else:
            positional.append(child)
    return positional, keywords


def walk(node: Node) -> Iterator[Node]:
    """Every named node under ``node`` (itself included), parents before children."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))


def identifiers_in(node: Node) -> list[str]:
    """The names of every identifier under ``node``, in source order."""
    return [text_of(item) for item in walk(node) if item.type in IDENTIFIER_TYPES]


def enclosing_function(node: Node) -> Node | None:
    """The innermost function that contains ``node``, or ``None`` at module level."""
    current = node.parent
    while current is not None:
        if current.type in FUNCTION_TYPES:
            return current
        current = current.parent
    return None


def function_name(function: Node) -> str | None:
    """The declared name of ``function`` (a variable-bound arrow function gets the variable's)."""
    name = function.child_by_field_name("name")
    if name is not None:
        return text_of(name)
    parent = function.parent
    if parent is not None and parent.type == "variable_declarator":
        bound = parent.child_by_field_name("name")
        return text_of(bound) if bound is not None else None
    return None


_TS_HARMLESS: Final = frozenset({"number", "boolean", "bigint", "Date"})


def function_parameters(function: Node) -> set[str]:
    """The parameter names of ``function`` that can carry caller input."""
    holder = function.child_by_field_name("parameters") or function.child_by_field_name("parameter")
    if holder is None:  # Kotlin's grammar has no field names
        holder = next(
            (c for c in function.named_children if c.type == "function_value_parameters"), None
        )
    if holder is None:
        return set()
    if holder.type in IDENTIFIER_TYPES:
        return {text_of(holder)}
    typed = typed_parameters(holder)
    nested = literal_parameters(function)
    if typed is not None or nested:
        declared = {**nested, **(typed or {})}
        return {name for name, kind in declared.items() if not is_harmless(kind)}
    names: set[str] = set()
    for child in holder.named_children:
        target = _parameter_name(child)
        if target.type in IDENTIFIER_TYPES:
            names.add(text_of(target))
        elif target.type == "object_pattern":
            names.update(
                text_of(item)
                for item in walk(target)
                if item.type in IDENTIFIER_TYPES
                or item.type == "shorthand_property_identifier_pattern"
            )
    return names - NON_INPUT_PARAMETERS


_NAME_FIELDS: Final = MappingProxyType(
    {
        "required_parameter": "pattern",  # TypeScript
        "optional_parameter": "pattern",
        "default_parameter": "name",
        "typed_default_parameter": "name",
        "assignment_pattern": "left",
        "simple_parameter": "name",
        "property_promotion_parameter": "name",
        "parameter": "name",
    }
)
_WRAPPED_NAMES: Final = frozenset(
    {"typed_parameter", "rest_pattern", "list_splat_pattern", "dictionary_splat_pattern"}
)


def _parameter_name(child: Node) -> Node:
    """The node that names one entry of a parameter list; the entry itself when none does."""
    if child.type in {"required_parameter", "optional_parameter"}:
        annotation = child.child_by_field_name("type")
        if annotation is not None and text_of(annotation).strip(": ") in _TS_HARMLESS:
            return annotation  # a number holds no text of the caller
    if child.type in PHP_PARAMETERS and is_harmless(text_of_type(child)):
        return child  # ``int $id``
    target = child
    if child.type in _NAME_FIELDS:
        target = child.child_by_field_name(_NAME_FIELDS[child.type]) or next(
            (n for n in child.named_children if n.type in IDENTIFIER_TYPES | {"variable_name"}),
            child,
        )
    if target.type in _WRAPPED_NAMES and target.named_children:
        target = target.named_children[0]
    if target.type == "variable_name":  # PHP ``$name``
        target = next((n for n in target.named_children if n.type == "name"), target)
    return target


def assignments_of(scope: Node, name: str, *, module_level: bool = False) -> list[Node]:
    """The right-hand sides assigned to ``name`` in ``scope`` (module level: statements only)."""
    if not module_level:
        return list(_assignments_in(scope).get(name, ()))
    statements = (item for child in scope.named_children for item in _statement_nodes(child))
    return [value for node in statements for key, value in _assigned(node) if key == name]


@lru_cache(maxsize=16)
def _assignments_in(scope: Node) -> Mapping[str, tuple[Node, ...]]:
    """Every name assigned in ``scope`` with its values, read from the tree once."""
    found: dict[str, list[Node]] = {}
    for node in walk(scope):
        for name, value in _assigned(node):
            found.setdefault(name, []).append(value)
    return MappingProxyType({name: tuple(values) for name, values in found.items()})


def forget_functions() -> None:
    """Drop what is remembered about the last functions read, so no tree of a client stays."""
    _assignments_in.cache_clear()


def _assigned(node: Node) -> Iterator[tuple[str, Node]]:
    """The names ``node`` itself assigns to, each with the value."""
    for named, value in go_assignments(node):
        yield text_of(named), value
    if node.type not in ASSIGNMENT_TYPES:
        return
    target = node.child_by_field_name("left") or node.child_by_field_name("name")
    held = node.child_by_field_name("right") or node.child_by_field_name("value")
    children = node.named_children
    if held is None and node.type == "variable_declarator" and len(children) > 1:
        held = children[-1]  # C# has no field for it
    if target is None or held is None:
        return
    if target.type == "variable_name":  # PHP writes ``$name``; both forms are asked for
        yield text_of(target), held
        yield text_of(target).removeprefix("$"), held
    elif (name := dotted(target)) is not None:
        yield name, held


def _statement_nodes(statement: Node) -> Iterator[Node]:
    yield statement
    if statement.type in {"expression_statement", "lexical_declaration", "variable_declaration"}:
        yield from statement.named_children
    yield from top_level_declarations(statement)


def is_static_string(node: Node) -> bool:
    """A string with no interpolation: a plain literal, adjacent literals, a plain template."""
    if node.type in {
        "string",
        "encapsed_string",
        "interpolated_string_expression",
        "string_literal",
        "interpreted_string_literal",
        "raw_string_literal",
    }:
        return all(
            child.type not in INTERPOLATION_TYPES | {"variable_name", "interpolated_identifier"}
            for child in node.named_children
        )
    if node.type == "template_string":
        return all(child.type != "template_substitution" for child in node.named_children)
    if node.type == "concatenated_string":
        return all(is_static_string(child) for child in node.named_children)
    return False


TRANSPARENT: Final = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "type_assertion",
    }
)
"""Forms that only group a value or, in TypeScript, tell the compiler its type."""


def _inside(node: Node) -> Node:
    """The value of a ``TRANSPARENT`` form: the last child of ``<T>x``, the first of the others."""
    return node.named_children[-1 if node.type == "type_assertion" else 0]


def is_literal(node: Node) -> bool:
    """A value with no variable part: a static string, a number, a boolean or null."""
    if node.type in _STATIC_LITERALS or is_static_string(node):
        return True
    if node.type in TRANSPARENT and node.named_children:
        return is_literal(_inside(node))
    if node.type in {"tuple", "list", "array"}:
        return all(is_literal(child) for child in node.named_children)
    return False


def _operator(node: Node) -> str:
    operator = node.child_by_field_name("operator")
    if operator is None:  # Kotlin's additive_expression has the operator as an unnamed child
        operator = next((c for c in node.children if not c.is_named and not c.is_extra), None)
    return text_of(operator) if operator is not None else ""


def string_parts(node: Node) -> list[Node] | None:
    """The non-literal operands that go into a string built at run time, or ``None``.

    ``None`` means ``node`` is not a string-building expression at all (an identifier, a call to
    something else). An empty list is a string made only of literals. A formatted string, a
    ``+`` or ``%`` chain with a string operand, ``.format(...)`` and ``.concat(...)`` are the
    building forms.
    """
    kind = node.type
    if kind in STRING_KINDS:
        parts: list[Node] = []
        for child in node.named_children:
            if child.type in {"variable_name", "interpolated_identifier"}:
                parts.append(child)  # PHP "x$v" and Kotlin "x$v": the variable is the child
            elif child.type in INTERPOLATION_TYPES:
                inner = child.child_by_field_name("expression") or next(
                    (c for c in child.named_children if c.type != "interpolation_brace"), None
                )
                if inner is not None:
                    parts.append(inner)
            elif kind == "concatenated_string":
                parts.extend(string_parts(child) or [])
        return parts
    if kind in TRANSPARENT and node.named_children:
        return string_parts(_inside(node))
    if kind in BINARY_KINDS and _operator(node) in CONCAT_OPERATORS:
        return _chain_parts(node)
    if kind == "cast_expression":
        value = node.child_by_field_name("value")
        return None if value is None or is_converted(node) else string_parts(value)
    if kind in _CHOICES:
        branches = [string_parts(item) for item in _branches(node)]
        found = [part for branch in branches for part in branch or []]
        return found if any(branch is not None for branch in branches) else None
    return _call_parts(node) if kind in CALL_TYPES | FORMAT_CALLS else None


_CHOICES: Final = frozenset({"ternary_expression", "conditional_expression"})
"""``c ? a : b`` in Java and in C# and PHP (Python's ``a if c else b`` has no field names)."""


def _branches(node: Node) -> list[Node]:
    names = ("consequence", "body", "alternative")
    return [item for name in names if (item := node.child_by_field_name(name)) is not None]


def _call_parts(node: Node) -> list[Node] | None:
    """``string_parts`` of a call: a formatting function, ``.format(...)`` or ``.concat(...)``."""
    made = formatted(node)
    if made is not None:
        return [item for item in (made[0], *made[1]) if item is not None and not is_literal(item)]
    is_method = node.type in {"method_invocation", "invocation_expression"}
    built = builder_parts(node, enclosing_function(node)) if is_method else None
    if node.type == "method_invocation" and _named(node) == "concat":  # Java "a".concat(b)
        owner = node.child_by_field_name("object")
        built = arguments_of(node) if owner is None else [owner, *arguments_of(node)]
    if built is not None:
        return _operands_of_strings(built)
    function = node.child_by_field_name("function")
    if function is None:
        return None
    member = function.child_by_field_name("attribute") or function.child_by_field_name("property")
    owner = function.child_by_field_name("object")
    if member is None or owner is None or text_of(member) not in {"format", "concat"}:
        return None
    inner = string_parts(owner)
    if inner is None:
        return None
    args, _ = call_arguments(node)
    return [item for item in args if not is_literal(item)] + inner


def _named(call: Node) -> str:
    name = call.child_by_field_name("name")
    return text_of(name) if name is not None else ""


def _operands_of_strings(operands: list[Node]) -> list[Node] | None:
    """``_operand_parts`` when some operand is a string, else ``None``."""
    if not any(string_parts(item) is not None for item in operands):
        return None
    return _operand_parts(operands)


def _operand_parts(operands: list[Node]) -> list[Node]:
    """What each of ``operands``, joined to one string, adds that is not a literal."""
    parts: list[Node] = []
    for item in operands:
        nested = string_parts(item)
        if nested is not None:
            parts.extend(nested)
        elif not is_literal(item):
            parts.append(item)
    return parts


def _chain_parts(node: Node) -> list[Node] | None:
    """The operands of a ``+`` or ``%`` chain, or ``None`` when no operand is a string."""
    operands: list[Node] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in BINARY_KINDS and _operator(current) in CONCAT_OPERATORS:
            left, right = current.child_by_field_name("left"), current.child_by_field_name("right")
            stack.extend(item for item in (right, left) if item is not None)
        else:
            operands.append(current)
    operands.reverse()
    if not any(string_parts(item) is not None for item in operands):
        return None
    parts: list[Node] = []
    for item in operands:
        nested = string_parts(item)
        if nested is not None:
            parts.extend(nested)
        elif (
            item.type in {"tuple", "parenthesized_expression", "list"}
            and node.type == "binary_operator"
        ):
            parts.extend(child for child in item.named_children if not is_literal(child))
        elif not is_literal(item):
            parts.append(item)
    return parts


_CONSTANT_NAME: Final = re.compile(r"(?:\w{1,200}\.){0,5}[A-Z][A-Z0-9_]{1,200}")


def dynamic_parts(node: Node) -> list[Node]:
    """The parts of a string built at run time that can hold text from outside.

    In PHP and in a language that declares types, a lone variable stands for everything assigned
    to it above (``sql = "..."; sql += id; statement.executeQuery(sql)``), and a constant
    (``"SELECT * FROM " + TABLE``), a number and a value turned into one are left out: none of
    them can change what the string means.
    """
    function, root = enclosing_function(node), node
    while root.parent is not None:
        root = root.parent
    php = _is_php(root)
    if node.type in _VARIABLES:
        parts = _variable_parts(node, function, root, set(), php=php) or []
    else:
        parts = string_parts(node) or []
        if not (php or _holds_typed_string(node)):
            return parts
    if len(parts) > MAX_JUDGED_PARTS:
        return parts  # too long to read piece by piece: report it rather than call it safe
    return [part for part in parts if not _is_fixed(part, function, root)]


_VARIABLES: Final = frozenset({"identifier", "variable_name"})


def _is_php(root: Node) -> bool:
    return any(child.type == "php_tag" for child in root.children[:2])


def _is_fixed(part: Node, function: Node | None, root: Node) -> bool:
    """Whether the program, not its input, decides the text of ``part``."""
    while part.type in TRANSPARENT and part.named_children:
        part = _inside(part)
    if _CONSTANT_NAME.fullmatch(text_of(part)) or is_converted(part):
        return True
    if part.type not in IDENTIFIER_TYPES | {"variable_name"}:
        return False
    value = resolve_string(part, function, root)
    return (
        is_literal(value)
        or is_converted(value)
        or is_harmless(declared_type(text_of(part), function) or "")
    )


def _variable_parts(
    node: Node, function: Node | None, root: Node, seen: set[str], *, php: bool
) -> list[Node] | None:
    """What the assignments above ``node`` put into the string it names, or ``None``."""
    name, parts, is_string = text_of(node), [], False
    seen.add(name)
    written = [] if function is None else _written_before(function, name, node.start_byte)
    if not written:
        written = [(value, False) for value in assignments_of(root, name, module_level=True)]
    for value, is_added in written:
        if value.type in _VARIABLES and len(seen) <= MAX_RESOLVE_DEPTH:
            again = text_of(value) in seen
            found = [] if again else _variable_parts(value, function, root, seen, php=php)
        else:
            found = string_parts(value) if php or _holds_typed_string(value) else None
        if found is not None:
            is_string = True
            parts.extend(found)
        elif is_added and not is_literal(value):
            parts.append(value)
    return parts if is_string else None


_APPENDING: Final = frozenset({"+=", ".="})


def _written_before(function: Node, name: str, before: int) -> list[tuple[Node, bool]]:
    """The values given to ``name`` above byte ``before``, and whether each one is added to it."""
    found: list[tuple[Node, bool]] = []
    for assigned in assignments_of(function, name):
        value = assigned
        if value.start_byte >= before or value.parent is None:
            continue
        holder = value.parent if value.parent.type != "expression_list" else value.parent.parent
        operator = None if holder is None else holder.child_by_field_name("operator")
        is_added = operator is not None and text_of(operator) in _APPENDING
        while (
            value.type in BINARY_KINDS
            and _operator(value) in CONCAT_OPERATORS
            and (left := value.child_by_field_name("left")) is not None
            and (right := value.child_by_field_name("right")) is not None
            and text_of(_leftmost(left)) == name
        ):  # ``sql = sql + a + b``
            found.append((right, True))
            value, is_added = left, True
        if text_of(value) != name:
            found.append((value, is_added))
    return found


def _leftmost(node: Node) -> Node:
    while node.type in BINARY_KINDS and (left := node.child_by_field_name("left")) is not None:
        node = left
    return node


def _holds_typed_string(node: Node) -> bool:
    return any(item.type in TYPED_STRINGS for item in walk(node))


def static_text(node: Node) -> str:
    """Every static fragment of a string expression, joined."""
    return "".join(
        text_of(item) for item in walk(node) if item.type in {"string_content", "string_fragment"}
    )


def is_escaped(part: Node) -> bool:
    """True when ``part`` is a call to an escaping, quoting or number-coercing function."""
    if part.type not in CALL_TYPES:
        return False
    name = last_segment(callee_name(part)).lower()
    return name in ESCAPE_NAMES or name in _NUMBERISH


def resolve_string(node: Node, function: Node | None, root: Node, depth: int = 0) -> Node:
    """Follow an identifier to the expression it was assigned (one assignment, a few hops)."""
    current = node
    while current.type in _VARIABLES and depth < MAX_RESOLVE_DEPTH:
        name = text_of(current)
        values = assignments_of(function, name) if function is not None else []
        if not values:
            values = assignments_of(root, name, module_level=True)
        if len(values) != 1:
            break
        current, depth = values[0], depth + 1
    return current


_MEMBER_FIELDS: Final = {"method_invocation": "name", "field_access": "field"}


def is_request_derived(expression: Node, function: Node | None, root: Node) -> bool:
    """Whether ``expression`` uses caller input: a parameter, ``request`` data or a local.

    A local is followed through its assignments, ``MAX_RESOLVE_DEPTH`` hops at most. Each name is
    looked at once, so names assigned from each other many times cost no more than their number.
    """
    parameters = function_parameters(function) if function is not None else set()
    seen: set[str] = set()
    level = [expression]
    for _ in range(MAX_RESOLVE_DEPTH + 1):
        names = {name for item in level for name in _variables_in(item)} - seen
        if any(
            name in parameters
            or (name in REQUEST_ROOTS and not is_harmless(declared_type(name, function) or ""))
            for name in names
        ):
            return True
        if not names or function is None:
            return False
        seen |= names
        assigned = _assignments_in(function)
        level = [value for name in names for value in assigned.get(name, ())]
    return False


def _variables_in(expression: Node) -> Iterator[str]:
    """The names in ``expression`` that are variables, not the names of members."""
    for item in walk(expression):
        if item.type not in IDENTIFIER_TYPES or item.parent is None:
            continue
        if item.parent.type in {"attribute", "member_expression", "member_access_expression"}:
            owner = item.parent.child_by_field_name("object") or item.parent.child_by_field_name(
                "expression"
            )
            if owner is not None and owner.id != item.id:
                continue  # an attribute name, not a variable
        member = _MEMBER_FIELDS.get(item.parent.type)
        if member is not None:
            named = item.parent.child_by_field_name(member)
            if named is not None and named.id == item.id:
                continue  # the name of a Java method or field
        yield text_of(item)


def words(text: str) -> set[str]:
    """The identifier-like words of ``text``, lower-cased."""
    return {word.lower() for word in _WORD.findall(text)}
