"""What the structure perturbations need to know about each language (E26-02).

Owning epic: E26.

One ``PerturbSyntax`` per covered language names the node types a perturbation looks for and says
what a removed line becomes. The rules are in ``perturb``; a language without a table is returned
unchanged and the attestation says so (``perturb.not_covered``).

The tables are narrow on purpose, because a perturbation may not change what the code means:

* outside Python only a *local declaration* counts as a simple store (``int a = 1;``). An assignment
  can write a field that another thread reads, or call the setter of a property.
* a declared type can convert the value it is given. A helper of a typed language is inlined only
  when its parameters, its result and the variables of the call all have one whole-number type.
* in C and C++ nothing below a preprocessor conditional is touched, and no helper is inlined or
  outlined: a macro can change either.
"""

import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from tree_sitter import Node

from codekavach.core.models import Language
from codekavach.core.models.text import split_lines

_VARIABLES: Final = frozenset(
    {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
)
_WORD: Final = re.compile(r"[\w$]+")
_INTEGER: Final = re.compile(r"[0-9]+")

Store = tuple[str, frozenset[str]]
"""The name a statement writes and the names it reads."""


def walk(node: Node) -> Iterator[Node]:
    """``node`` and everything below it, in source order."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def text_of(node: Node) -> str:
    """The source text of ``node``."""
    return (node.text or b"").decode()


def word_counts(text: str) -> Mapping[str, int]:
    """How often each word stands in ``text``, strings and comments included.

    More than a count of the name nodes finds: a name in a macro, a template string or a call of
    ``eval`` keeps its statement in place.
    """
    return Counter(_WORD.findall(text))


def one_line(node: Node) -> bool:
    """Whether ``node`` starts and ends on the same line."""
    return bool(node.start_point[0] == node.end_point[0])


@dataclass(frozen=True, slots=True)
class PerturbSyntax:
    """The node types of one language that a perturbation reads, and the text it writes."""

    filler: str
    """What a removed line becomes: ``pass`` in Python, nothing where braces make the block, and
    ``;`` in JavaScript. A line there that starts with a bracket continues a line before it that
    has no semicolon, so what stood between the two cannot leave a gap."""
    blocks: frozenset[str]
    functions: frozenset[str]
    """Functions with a body; the nearest one around a statement makes its names local."""
    types: frozenset[str]
    """Classes and the like, whose body holds members and no statements."""
    refused: frozenset[str]
    """Constructs a helper perturbation does not work inside: loops, handlers, classes."""
    impure: frozenset[str]
    """Nodes that can run code or bind a name, so an expression holding one is not neutral."""
    store: Callable[[Node], Store | None]
    """Reads a one-line simple store, or ``None``."""
    # --- helpers that can be inlined; without a definition none is ---
    definition: str | None = None
    call: str = "call_expression"
    arguments: str = "arguments"
    parameters: Callable[[Node], tuple[tuple[str, str], ...] | None] = lambda _node: None
    """``(name, type)`` of each parameter, or ``None`` when one is not a plain name."""
    typed: bool = False
    """The language converts a value to a declared type, so the types have to be equal."""
    private: bool = False
    """A helper is a method, so it must say ``private static``."""
    # --- runs of statements that can move into a helper; without movable statements none does ---
    movable: frozenset[str] = frozenset()
    unmovable: frozenset[str] = frozenset()
    """Nodes that keep a run where it is: a jump, a suspension, a nested function."""
    neutral_runs: bool = False
    """A run may hold neutral stores only, because a call could throw a checked exception."""
    outline: tuple[str, str] = ("", "")
    """The helper and its call, with ``{name}`` and ``{body}``."""
    lines: int = 3
    """How many lines after its first a helper that can be inlined may take."""


# --- simple stores ------------------------------------------------------------------------------


def _value(right: Node | None, literals: frozenset[str], *, names: bool) -> frozenset[str] | None:
    """The names ``right`` reads when it is a literal or a name, else ``None``."""
    if right is None or not one_line(right):
        return None
    if right.type in literals:
        return frozenset()
    return frozenset({text_of(right)}) if names and right.type == "identifier" else None


def _made(name: Node | None, reads: frozenset[str] | None) -> Store | None:
    if name is None or name.type != "identifier" or reads is None:
        return None
    return text_of(name), reads


_PYTHON_LITERALS: Final = frozenset({"integer", "float", "string", "true", "false", "none"})


def _python_store(node: Node) -> Store | None:
    if node.type != "expression_statement" or node.named_child_count != 1:
        return None
    inner = node.named_children[0]
    if inner.type != "assignment" or not one_line(inner):
        return None
    right = inner.child_by_field_name("right")
    return _made(inner.child_by_field_name("left"), _value(right, _PYTHON_LITERALS, names=True))


def _declarators(node: Node, kind: str) -> list[Node]:
    return [child for child in node.named_children if child.type == kind]


_SCRIPT_LITERALS: Final = frozenset({"number", "string", "true", "false", "null", "undefined"})


def _script_store(node: Node) -> Store | None:
    if node.type not in {"lexical_declaration", "variable_declaration"} or not one_line(node):
        return None
    if [child.type for child in node.named_children] != ["variable_declarator"]:
        return None
    made = node.named_children[0]
    reads = _value(made.child_by_field_name("value"), _SCRIPT_LITERALS, names=True)
    return _made(made.child_by_field_name("name"), reads)


_JAVA_LITERALS: Final = frozenset(
    {
        "decimal_integer_literal", "hex_integer_literal", "octal_integer_literal",
        "binary_integer_literal", "decimal_floating_point_literal", "string_literal",
        "character_literal", "true", "false", "null_literal",
    }
)  # fmt: skip


def _java_store(node: Node) -> Store | None:
    if node.type != "local_variable_declaration" or not one_line(node):
        return None
    if any(text_of(c) != "final" for c in node.named_children if c.type == "modifiers"):
        return None
    made = _declarators(node, "variable_declarator")
    if len(made) != 1:
        return None
    reads = _value(made[0].child_by_field_name("value"), _JAVA_LITERALS, names=True)
    return _made(made[0].child_by_field_name("name"), reads)


_CSHARP_LITERALS: Final = frozenset(
    {
        "integer_literal", "real_literal", "string_literal", "character_literal",
        "boolean_literal", "null_literal",
    }
)  # fmt: skip
_PLAIN_CSHARP: Final = frozenset({"predefined_type", "implicit_type"})


def _csharp_store(node: Node) -> Store | None:
    """Literals of a built-in type only: a bare name may be a property, whose getter is code."""
    if node.type != "local_declaration_statement" or not one_line(node):
        return None
    if [child.type for child in node.named_children] != ["variable_declaration"]:
        return None
    if any(child.type in {"using", "await"} for child in node.children):
        return None
    declaration = node.named_children[0]
    made = _declarators(declaration, "variable_declarator")
    kind = declaration.child_by_field_name("type")
    if len(made) != 1 or kind is None or kind.type not in _PLAIN_CSHARP:
        return None
    parts = made[0].named_children
    if len(parts) != 2:
        return None
    return _made(parts[0], _value(parts[1], _CSHARP_LITERALS, names=False))


_GO_LITERALS: Final = frozenset(
    {
        "int_literal", "float_literal", "interpreted_string_literal", "raw_string_literal",
        "rune_literal", "true", "false", "nil",
    }
)  # fmt: skip


def _go_store(node: Node) -> Store | None:
    if node.type != "short_var_declaration" or not one_line(node):
        return None
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if left is None or right is None:
        return None
    if left.named_child_count != 1 or right.named_child_count != 1:
        return None
    return _made(left.named_children[0], _value(right.named_children[0], _GO_LITERALS, names=True))


_C_LITERALS: Final = frozenset(
    {"number_literal", "string_literal", "char_literal", "true", "false", "null"}
)
_C_TYPES: Final = frozenset({"primitive_type", "sized_type_specifier"})


def _c_store(node: Node) -> Store | None:
    """A built-in type without ``static``, ``volatile`` or a constructor behind it."""
    if node.type != "declaration" or not one_line(node):
        return None
    kinds = [child.type for child in node.named_children]
    if len(kinds) != 2 or kinds[0] not in _C_TYPES or kinds[1] != "init_declarator":
        return None
    made = node.named_children[1]
    reads = _value(made.child_by_field_name("value"), _C_LITERALS, names=True)
    return _made(made.child_by_field_name("declarator"), reads)


# --- parameters ---------------------------------------------------------------------------------


def _plain_parameters(node: Node) -> tuple[tuple[str, str], ...] | None:
    """Parameters that are names and nothing else (Python, JavaScript)."""
    if any(child.type != "identifier" for child in node.named_children):
        return None
    return tuple((text_of(child), "") for child in node.named_children)


def _typescript_parameters(node: Node) -> tuple[tuple[str, str], ...] | None:
    found = []
    for child in node.named_children:
        name = child.child_by_field_name("pattern")
        if child.type != "required_parameter" or name is None or name.type != "identifier":
            return None
        if child.child_by_field_name("value") is not None or name.start_byte != child.start_byte:
            return None
        found.append((text_of(name), ""))
    return tuple(found)


def _declared_parameters(node: Node) -> tuple[tuple[str, str], ...] | None:
    """Parameters with a type (Java, C#, Go); ``a, b int`` names two."""
    found = []
    for child in node.named_children:
        kind = child.child_by_field_name("type")
        names = [part for part in child.named_children if part.type == "identifier"]
        if kind is None or not names or len(names) + 1 != child.named_child_count:
            return None
        found += [(text_of(name), text_of(kind)) for name in names]
    return tuple(found)


# --- the tables ---------------------------------------------------------------------------------

_PYTHON: Final = PerturbSyntax(
    filler="pass",
    blocks=frozenset({"block"}),
    functions=frozenset({"function_definition"}),
    types=frozenset({"class_definition"}),
    refused=frozenset(
        {
            "try_statement", "for_statement", "while_statement", "with_statement",
            "class_definition", "decorated_definition", "lambda",
        }
    ),
    impure=frozenset(
        {
            "call", "await", "yield", "named_expression", "lambda", "list_comprehension",
            "set_comprehension", "dictionary_comprehension", "generator_expression", "subscript",
            "attribute",
        }
    ),
    store=_python_store,
    definition="function_definition",
    call="call",
    arguments="argument_list",
    parameters=_plain_parameters,
    movable=frozenset({"expression_statement", "pass_statement"}),
    unmovable=frozenset({"yield", "await", "named_expression", "lambda"}),
    outline=("def {name}(): {body}", "{name}()"),
    lines=1,
)  # fmt: skip

_SCRIPT_CLASSES: Final = frozenset({"class_declaration", "class", "abstract_class_declaration"})
_SCRIPT_FUNCTIONS: Final = frozenset(
    {"function_declaration", "function_expression", "arrow_function", "method_definition"}
)


def _script(parameters: Callable[[Node], tuple[tuple[str, str], ...] | None]) -> PerturbSyntax:
    return PerturbSyntax(
        filler=";",
        blocks=frozenset({"statement_block"}),
        functions=_SCRIPT_FUNCTIONS,
        types=_SCRIPT_CLASSES,
        refused=_SCRIPT_CLASSES
        | {
            "try_statement", "for_statement", "for_in_statement", "while_statement",
            "do_statement", "with_statement", "switch_statement", "labeled_statement",
            "export_statement",
        },
        impure=frozenset(
            {
                "call_expression", "new_expression", "await_expression", "yield_expression",
                "assignment_expression", "augmented_assignment_expression", "update_expression",
                "arrow_function", "function_expression", "class", "member_expression",
                "subscript_expression", "template_string", "object", "array", "this", "super",
                "sequence_expression", "spread_element", "ERROR",
            }
        ),
        store=_script_store,
        definition="function_declaration",
        parameters=parameters,
        movable=frozenset({"expression_statement", "lexical_declaration", "variable_declaration"}),
        unmovable=frozenset(
            {"yield_expression", "await_expression", "arrow_function", "function_expression",
             "class"}
        ),
        outline=("const {name} = () => {{ {body}; }};", "{name}();"),
    )  # fmt: skip


_LOOPS_AND_HANDLERS: Final = frozenset(
    {
        "try_statement", "try_with_resources_statement", "for_statement", "enhanced_for_statement",
        "while_statement", "do_statement", "synchronized_statement", "switch_expression",
        "switch_statement", "foreach_statement", "using_statement",
        "lock_statement", "fixed_statement", "unsafe_statement", "checked_statement",
        "anonymous_method_expression", "local_function_statement", "labeled_statement",
    }
)  # fmt: skip

SYNTAX: Final[Mapping[Language, PerturbSyntax]] = {
    Language.PYTHON: _PYTHON,
    Language.JAVASCRIPT: _script(_plain_parameters),
    Language.TYPESCRIPT: _script(_typescript_parameters),
    Language.JAVA: PerturbSyntax(
        filler="",
        blocks=frozenset({"block", "constructor_body"}),
        functions=frozenset(
            {"method_declaration", "constructor_declaration", "lambda_expression"}
        ),
        types=frozenset({"class_declaration", "interface_declaration", "enum_declaration"}),
        refused=_LOOPS_AND_HANDLERS,
        impure=frozenset(),
        store=_java_store,
        definition="method_declaration",
        call="method_invocation",
        arguments="argument_list",
        parameters=_declared_parameters,
        typed=True,
        private=True,
        movable=frozenset({"local_variable_declaration"}),
        neutral_runs=True,
        outline=("Runnable {name} = () -> {{ {body}; }};", "{name}.run();"),
    ),
    Language.CSHARP: PerturbSyntax(
        filler="",
        blocks=frozenset({"block"}),
        functions=frozenset(
            {"method_declaration", "constructor_declaration", "local_function_statement",
             "lambda_expression"}
        ),
        types=frozenset({"class_declaration", "struct_declaration", "record_declaration"}),
        refused=_LOOPS_AND_HANDLERS,
        impure=frozenset(),
        store=_csharp_store,
        definition="method_declaration",
        call="invocation_expression",
        arguments="argument_list",
        parameters=_declared_parameters,
        typed=True,
        private=True,
        movable=frozenset({"local_declaration_statement"}),
        neutral_runs=True,
        outline=("void {name}() {{ {body}; }}", "{name}();"),
    ),
    Language.GO: PerturbSyntax(
        filler="",
        blocks=frozenset({"block", "statement_list"}),
        functions=frozenset({"function_declaration", "method_declaration", "func_literal"}),
        types=frozenset({"type_declaration"}),
        refused=frozenset(
            {"for_statement", "select_statement", "expression_switch_statement",
             "type_switch_statement", "labeled_statement"}
        ),
        impure=frozenset(),
        store=_go_store,
        definition="function_declaration",
        arguments="argument_list",
        parameters=_declared_parameters,
        typed=True,
        movable=frozenset({"short_var_declaration"}),
        neutral_runs=True,
        outline=("{name} := func() {{ {body} }}", "{name}()"),
    ),
    **{
        language: PerturbSyntax(
            filler="",
            blocks=frozenset({"compound_statement"}),
            functions=frozenset({"function_definition", "lambda_expression"}),
            types=frozenset({"class_specifier", "struct_specifier", "union_specifier"}),
            refused=frozenset(),
            impure=frozenset(),
            store=_c_store,
        )
        for language in (Language.C, Language.CPP)
    },
}  # fmt: skip


# --- questions about a node -----------------------------------------------------------------------


def _ancestors(node: Node) -> Iterator[Node]:
    parent = node.parent
    while parent is not None:
        yield parent
        parent = parent.parent


def inside_refused(node: Node, syntax: PerturbSyntax) -> bool:
    """Whether ``node`` stands in a construct a helper perturbation does not work inside."""
    return any(each.type in syntax.refused for each in _ancestors(node)) or conditional(node)


def conditional(node: Node) -> bool:
    """Whether the preprocessor decides if the code of ``node`` exists."""
    return any(each.type.startswith("preproc") for each in _ancestors(node))


def is_local(node: Node, syntax: PerturbSyntax) -> bool:
    """Whether the statement ``node`` stands in the block of a function.

    A name of a module or a class may be read by a file that is not in the payload.
    """
    if node.parent is None or node.parent.type not in syntax.blocks:
        return False
    for each in _ancestors(node):
        if each.type in syntax.types:
            return False
        if each.type in syntax.functions:
            return True
    return False


def alone_on_lines(node: Node, lines: Sequence[str]) -> bool:
    """Whether nothing but ``node`` is written on the lines that it takes."""
    first, last = node.start_point[0], node.end_point[0]
    own = split_lines(text_of(node))
    written = [line.strip() for line in lines[first : last + 1]]
    written[-1] = written[-1].rstrip("; \t")
    own = [line.strip() for line in own]
    own[-1] = own[-1].rstrip("; \t")
    return written == own


def variables(node: Node) -> frozenset[str]:
    """The variables and functions that ``node`` names; members of an object are not among them."""
    return frozenset(text_of(each) for each in walk(node) if each.type in _VARIABLES)


def neutral(node: Node, syntax: PerturbSyntax) -> bool:
    """Whether evaluating ``node`` runs no code of the client and binds nothing."""
    if syntax.typed:
        return _is_arithmetic(node)
    return not any(each.type in syntax.impure for each in walk(node))


# --- one arithmetic type ------------------------------------------------------------------------

_WHOLE: Final = frozenset({"int", "long", "int32", "int64", "uint32", "uint64"})
_ARITHMETIC: Final = frozenset({"binary_expression", "parenthesized_expression", "expression_list"})
_OPERATORS: Final = frozenset({"+", "-", "*", "(", ")"})
_INTEGERS: Final = frozenset({"decimal_integer_literal", "integer_literal", "int_literal"})


def _is_arithmetic(node: Node) -> bool:
    """``node`` holds plus, minus, times, names and small whole numbers only."""
    for each in walk(node):
        if each.type in _INTEGERS:
            if _INTEGER.fullmatch(text_of(each)) is None or len(text_of(each)) > 9:
                return False
        elif each.type not in _ARITHMETIC | _OPERATORS | {"identifier"}:
            return False
    return True


def declared_type(name: str, call: Node, syntax: PerturbSyntax) -> str | None:
    """The type of ``name`` at ``call``, when one declaration in reach of the call states it.

    A second declaration of the name anywhere in the function gives ``None``: which one the call
    sees would need the scope rules of the language.
    """
    above = list(_ancestors(call))
    function = next((each for each in above if each.type in syntax.functions), None)
    if function is None:
        return None
    in_reach = {each.id for each in above[: above.index(function) + 1]}
    found: list[str | None] = []
    for each in walk(function):
        if each.id == function.id:
            continue
        if each.type in {"short_var_declaration", "range_clause"}:  # Go: a type that is not stated
            left = each.child_by_field_name("left")
            if left is not None and name in variables(left):
                found.append(None)
        kind = each.child_by_field_name("type")
        if kind is None:
            continue
        names = [part for part in each.named_children if part.type == "identifier"]
        for made in _declarators(each, "variable_declarator"):
            names += [part for part in made.named_children[:1] if part.type == "identifier"]
        if name not in map(text_of, names):
            continue
        # A parameter stands in the list of the function; a variable in a block around the call.
        outer = each.parent
        while outer is not None and outer.type not in syntax.blocks | syntax.functions:
            outer = outer.parent
        reached = outer is not None and outer.id in in_reach and each.start_byte < call.start_byte
        found.append(text_of(kind) if reached else None)
    return found[0] if len(found) == 1 else None


def one_type(definition: Node, parameters: Sequence[tuple[str, str]]) -> str | None:
    """The whole-number type that every parameter and the result of ``definition`` have."""
    kinds = {kind for _, kind in parameters}
    for field in ("type", "returns", "result"):
        result = definition.child_by_field_name(field)
        if result is not None:
            kinds.add(text_of(result))
            return kinds.pop() if len(kinds) == 1 and kinds <= _WHOLE else None
    return None


def enclosing_type(node: Node, syntax: PerturbSyntax) -> int | None:
    """The class around ``node``, by its node number."""
    return next((each.id for each in _ancestors(node) if each.type in syntax.types), None)


def is_private(definition: Node, syntax: PerturbSyntax) -> bool:
    """Whether nothing outside the class can call ``definition`` (always so without classes)."""
    if not syntax.private:
        return True
    words = [
        word
        for child in definition.named_children
        if child.type in {"modifiers", "modifier", "attribute_list"}
        for word in text_of(child).split()
    ]
    return sorted(words) == ["private", "static"]


__all__ = [
    "SYNTAX",
    "PerturbSyntax",
    "Store",
    "alone_on_lines",
    "conditional",
    "declared_type",
    "enclosing_type",
    "inside_refused",
    "is_local",
    "is_private",
    "neutral",
    "one_line",
    "one_type",
    "text_of",
    "variables",
    "walk",
    "word_counts",
]
