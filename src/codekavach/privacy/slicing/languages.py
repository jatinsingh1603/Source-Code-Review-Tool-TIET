"""What each grammar calls a statement list, a function, a clause and a loop (issue #253).

Owning epic: E11.

``codekavach.privacy.slicing.shape`` reads the structure of a file in terms of a few roles: a
*list* holds statements or declarations one after another, a *function* and a *class* own a list,
a *clause* cannot stand without the statement it belongs to, a *whole* statement is never cut. The
tree-sitter grammars name these roles differently, so each supported language has one
``LanguageShape`` here and nothing else in the slicer names a node type of one language.

A role that is missing from a table is safe: a statement whose list is not named here is cut with
the statement around it, which sends more context and never a broken slice (every cut is parsed
again before it is used). ``switch`` groups, ``begin`` blocks and an ``else`` without a list of its
own are left out on purpose for that reason.

**Preprocessor conditionals.** ``#if``, ``#ifdef`` and their branches are ``directives``. Inside a
function a conditional is one statement and is taken whole or left out whole. Around functions (an
include guard, a platform section) its directive lines are kept as the frame of what is taken, so
no ``#if`` is ever sent without its ``#endif``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from codekavach.core.models import Language


class Closing(StrEnum):
    """How a block ends: by indentation, by a ``}`` or by the keyword ``end``."""

    INDENT = "indent"
    BRACE = "brace"
    END = "end"


_NONE: Final[frozenset[str]] = frozenset()
HEREDOC_BODY: Final = "heredoc_body"
"""Ruby's node for the text of a heredoc: a sibling that follows the statement that opens it."""


@dataclass(frozen=True, slots=True)
class LanguageShape:
    """The node types of one grammar by the role they play in a slice."""

    closing: Closing
    roots: frozenset[str]
    # Nodes whose named children are statements or declarations, the roots included.
    lists: frozenset[str]
    functions: frozenset[str]
    classes: frozenset[str]
    clauses: frozenset[str]
    wholes: frozenset[str]
    # Types shown whole when one is asked for: they hold no method body (an interface, a struct).
    short_types: frozenset[str]
    imports: frozenset[str]
    loops: frozenset[str]
    guards: frozenset[str]
    terminators: frozenset[str]
    # Calls that never return (``panic``, ``exit``, Ruby's ``raise``), as the callee is written.
    exits: frozenset[str] = _NONE
    # Nodes between a list and the statement or definition that owns it.
    wrappers: frozenset[str] = _NONE
    # Nodes around a definition that belong to its header (decorators, a template line).
    prefixes: frozenset[str] = _NONE
    # Members of a list that change what its other members mean (a method-level ``rescue``).
    companions: frozenset[str] = _NONE
    directives: frozenset[str] = _NONE
    calls: frozenset[str] = _NONE
    comments: frozenset[str] = frozenset({"comment"})
    # Whether an import that binds no name (``using System.Data``, ``#include``) is kept, because
    # it is what makes the public names of the slice recognisable.
    unbound_imports: bool = False
    # Whether a variable passed to a call or used as its receiver may be changed by it.
    calls_may_write: bool = False


_SCRIPT_IMPORTS: Final = frozenset(
    {
        "import_statement",
        "import_from_statement",
        "future_import_statement",
        "lexical_declaration",
        "variable_declaration",
        "expression_statement",
    }
)

_PYTHON: Final = LanguageShape(
    closing=Closing.INDENT,
    roots=frozenset({"module"}),
    lists=frozenset({"module", "block"}),
    functions=frozenset({"function_definition"}),
    classes=frozenset({"class_definition"}),
    clauses=frozenset(
        {
            "else_clause",
            "elif_clause",
            "except_clause",
            "except_group_clause",
            "finally_clause",
            "case_clause",
        }
    ),
    wholes=frozenset({"try_statement", "try_star_statement", "match_statement"}),
    short_types=_NONE,
    imports=_SCRIPT_IMPORTS,
    loops=frozenset({"for_statement", "while_statement"}),
    guards=frozenset({"if_statement", "assert_statement"}),
    terminators=frozenset(
        {"return_statement", "raise_statement", "continue_statement", "break_statement"}
    ),
    prefixes=frozenset({"decorated_definition"}),
    calls=frozenset({"call"}),
)

_JAVASCRIPT: Final = LanguageShape(
    closing=Closing.BRACE,
    roots=frozenset({"program"}),
    lists=frozenset({"program", "statement_block", "class_body"}),
    functions=frozenset(
        {
            "function_declaration",
            "generator_function_declaration",
            "function_expression",
            "function",
            "generator_function",
            "arrow_function",
            "method_definition",
        }
    ),
    classes=frozenset({"class_declaration", "abstract_class_declaration", "class"}),
    clauses=frozenset(
        {"else_clause", "finally_clause", "catch_clause", "switch_case", "switch_default"}
    ),
    wholes=frozenset({"try_statement", "switch_statement"}),
    short_types=frozenset({"interface_declaration", "type_alias_declaration", "enum_declaration"}),
    imports=_SCRIPT_IMPORTS,
    loops=frozenset(
        {"for_statement", "while_statement", "for_in_statement", "do_statement", "for_of_statement"}
    ),
    guards=frozenset({"if_statement"}),
    terminators=frozenset(
        {"return_statement", "continue_statement", "break_statement", "throw_statement"}
    ),
    calls=frozenset({"call_expression", "new_expression"}),
)

_JAVA: Final = LanguageShape(
    closing=Closing.BRACE,
    roots=frozenset({"program"}),
    lists=frozenset(
        {
            "program",
            "block",
            "constructor_body",
            "class_body",
            "interface_body",
            "annotation_type_body",
            "enum_body_declarations",
        }
    ),
    functions=frozenset(
        {
            "method_declaration",
            "constructor_declaration",
            "compact_constructor_declaration",
            "lambda_expression",
        }
    ),
    classes=frozenset(
        {
            "class_declaration",
            "interface_declaration",
            "enum_declaration",
            "record_declaration",
            "annotation_type_declaration",
        }
    ),
    clauses=frozenset({"catch_clause", "finally_clause"}),
    wholes=frozenset({"try_statement", "try_with_resources_statement", "switch_expression"}),
    short_types=frozenset(
        {"interface_declaration", "enum_declaration", "annotation_type_declaration"}
    ),
    imports=frozenset({"import_declaration"}),
    loops=frozenset({"for_statement", "enhanced_for_statement", "while_statement", "do_statement"}),
    guards=frozenset({"if_statement", "assert_statement"}),
    terminators=frozenset(
        {"return_statement", "throw_statement", "continue_statement", "break_statement"}
    ),
    exits=frozenset({"System.exit"}),
    wrappers=frozenset({"enum_body"}),
    calls=frozenset({"method_invocation", "object_creation_expression"}),
    comments=frozenset({"line_comment", "block_comment"}),
    unbound_imports=True,
    calls_may_write=True,
)

_GO: Final = LanguageShape(
    closing=Closing.BRACE,
    roots=frozenset({"source_file"}),
    lists=frozenset({"source_file", "block"}),
    functions=frozenset({"function_declaration", "method_declaration", "func_literal"}),
    classes=_NONE,  # a Go type holds no methods, so nothing is nested in one
    clauses=_NONE,
    wholes=frozenset({"expression_switch_statement", "type_switch_statement", "select_statement"}),
    short_types=frozenset({"type_spec", "type_alias"}),
    imports=frozenset({"import_declaration"}),
    loops=frozenset({"for_statement"}),
    guards=frozenset({"if_statement"}),
    terminators=frozenset(
        {"return_statement", "continue_statement", "break_statement", "goto_statement"}
    ),
    exits=frozenset({"panic", "os.Exit", "log.Fatal", "log.Fatalf", "log.Fatalln"}),
    calls=frozenset({"call_expression"}),
    unbound_imports=True,
    calls_may_write=True,
)

_CSHARP: Final = LanguageShape(
    closing=Closing.BRACE,
    roots=frozenset({"compilation_unit"}),
    lists=frozenset({"compilation_unit", "block", "declaration_list"}),
    functions=frozenset(
        {
            "method_declaration",
            "constructor_declaration",
            "destructor_declaration",
            "local_function_statement",
            "operator_declaration",
            "lambda_expression",
            "anonymous_method_expression",
        }
    ),
    classes=frozenset(
        {
            "class_declaration",
            "struct_declaration",
            "interface_declaration",
            "record_declaration",
            "record_struct_declaration",
        }
    ),
    clauses=frozenset({"catch_clause", "finally_clause"}),
    wholes=frozenset({"try_statement", "switch_statement"}),
    short_types=frozenset({"interface_declaration", "enum_declaration", "delegate_declaration"}),
    imports=frozenset({"using_directive"}),
    loops=frozenset({"for_statement", "foreach_statement", "while_statement", "do_statement"}),
    guards=frozenset({"if_statement"}),
    terminators=frozenset(
        {
            "return_statement",
            "throw_statement",
            "continue_statement",
            "break_statement",
            "goto_statement",
        }
    ),
    exits=frozenset({"Environment.Exit"}),
    directives=frozenset({"preproc_if", "preproc_elif", "preproc_else"}),
    calls=frozenset({"invocation_expression", "object_creation_expression"}),
    unbound_imports=True,
    calls_may_write=True,
)

_C_DIRECTIVES: Final = frozenset(
    {"preproc_if", "preproc_ifdef", "preproc_elif", "preproc_elifdef", "preproc_else"}
)
_C_TERMINATORS: Final = frozenset(
    {"return_statement", "continue_statement", "break_statement", "goto_statement"}
)

_C: Final = LanguageShape(
    closing=Closing.BRACE,
    roots=frozenset({"translation_unit"}),
    lists=frozenset({"translation_unit", "compound_statement", "declaration_list"}),
    functions=frozenset({"function_definition"}),
    classes=_NONE,  # a struct holds no functions; its body is one declaration
    clauses=frozenset({"else_clause"}),
    wholes=frozenset({"switch_statement"}),
    short_types=frozenset({"struct_specifier", "union_specifier", "enum_specifier"}),
    imports=frozenset({"preproc_include"}),
    loops=frozenset({"for_statement", "while_statement", "do_statement"}),
    guards=frozenset({"if_statement"}),
    terminators=_C_TERMINATORS,
    exits=frozenset({"exit", "_exit", "abort", "longjmp"}),
    directives=_C_DIRECTIVES,
    calls=frozenset({"call_expression"}),
    unbound_imports=True,
    calls_may_write=True,
)

_CPP: Final = LanguageShape(
    closing=Closing.BRACE,
    roots=frozenset({"translation_unit"}),
    lists=frozenset(
        {
            "translation_unit",
            "compound_statement",
            "declaration_list",
            "field_declaration_list",
        }
    ),
    functions=frozenset({"function_definition", "lambda_expression"}),
    classes=frozenset({"class_specifier", "struct_specifier", "union_specifier"}),
    clauses=frozenset({"else_clause", "catch_clause"}),
    wholes=frozenset({"switch_statement", "try_statement"}),
    short_types=frozenset({"enum_specifier"}),
    imports=frozenset({"preproc_include"}),
    loops=frozenset({"for_statement", "for_range_loop", "while_statement", "do_statement"}),
    guards=frozenset({"if_statement"}),
    terminators=_C_TERMINATORS | {"throw_statement", "co_return_statement"},
    exits=frozenset({"exit", "_exit", "abort", "std::exit", "std::abort", "std::terminate"}),
    prefixes=frozenset({"template_declaration"}),
    directives=_C_DIRECTIVES,
    calls=frozenset({"call_expression", "new_expression"}),
    unbound_imports=True,
    calls_may_write=True,
)

_PHP: Final = LanguageShape(
    closing=Closing.BRACE,
    roots=frozenset({"program"}),
    lists=frozenset({"program", "compound_statement", "declaration_list", "enum_declaration_list"}),
    functions=frozenset(
        {"function_definition", "method_declaration", "anonymous_function", "arrow_function"}
    ),
    classes=frozenset(
        {"class_declaration", "interface_declaration", "trait_declaration", "enum_declaration"}
    ),
    clauses=frozenset({"else_clause", "else_if_clause", "catch_clause", "finally_clause"}),
    wholes=frozenset({"try_statement", "switch_statement"}),
    short_types=frozenset({"interface_declaration", "enum_declaration"}),
    imports=frozenset({"namespace_use_declaration"}),
    loops=frozenset({"for_statement", "foreach_statement", "while_statement", "do_statement"}),
    guards=frozenset({"if_statement"}),
    terminators=frozenset(
        {
            "return_statement",
            "throw_expression",
            "continue_statement",
            "break_statement",
            "goto_statement",
            "exit_statement",
        }
    ),
    calls=frozenset(
        {
            "function_call_expression",
            "member_call_expression",
            "nullsafe_member_call_expression",
            "scoped_call_expression",
            "object_creation_expression",
        }
    ),
    unbound_imports=True,
    calls_may_write=True,
)

_KOTLIN: Final = LanguageShape(
    closing=Closing.BRACE,
    roots=frozenset({"source_file", "import_list"}),
    lists=frozenset({"source_file", "import_list", "statements", "class_body", "enum_class_body"}),
    functions=frozenset(
        {"function_declaration", "secondary_constructor", "anonymous_function", "lambda_literal"}
    ),
    classes=frozenset({"class_declaration", "object_declaration", "companion_object"}),
    clauses=frozenset({"catch_block", "finally_block"}),
    wholes=frozenset({"try_expression", "when_expression"}),
    short_types=frozenset({"type_alias"}),
    imports=frozenset({"import_header"}),
    loops=frozenset({"for_statement", "while_statement", "do_while_statement"}),
    guards=frozenset({"if_expression"}),
    terminators=frozenset({"jump_expression"}),
    exits=frozenset({"exitProcess", "error", "TODO"}),
    wrappers=frozenset({"function_body", "control_structure_body"}),
    calls=frozenset({"call_expression"}),
    comments=frozenset({"line_comment", "multiline_comment"}),
    unbound_imports=True,
    calls_may_write=True,
)

_RUBY: Final = LanguageShape(
    closing=Closing.END,
    roots=frozenset({"program"}),
    lists=frozenset({"program", "body_statement", "then", "do", "block_body"}),
    functions=frozenset({"method", "singleton_method", "do_block", "block", "lambda"}),
    classes=frozenset({"class", "module", "singleton_class"}),
    clauses=frozenset({"elsif", "else", "rescue", "ensure", "when", "in_clause"}),
    wholes=frozenset({"begin", "case", "case_match"}),
    short_types=_NONE,
    imports=frozenset({"call"}),
    loops=frozenset({"for", "while", "until", "while_modifier", "until_modifier"}),
    guards=frozenset({"if", "unless", "if_modifier", "unless_modifier"}),
    terminators=frozenset({"return", "next", "break", "redo", "retry"}),
    exits=frozenset({"raise", "fail", "abort", "exit", "exit!", "throw"}),
    companions=frozenset({"rescue", "ensure", "else"}),
    calls=frozenset({"call"}),
    # The text of a heredoc is a node of its own after the statement that opens it.
    comments=frozenset({"comment", HEREDOC_BODY}),
    unbound_imports=True,
    calls_may_write=True,
)

SHAPES: Final[Mapping[Language, LanguageShape]] = {
    Language.PYTHON: _PYTHON,
    Language.JAVASCRIPT: _JAVASCRIPT,
    Language.TYPESCRIPT: _JAVASCRIPT,
    Language.JAVA: _JAVA,
    Language.GO: _GO,
    Language.CSHARP: _CSHARP,
    Language.C: _C,
    Language.CPP: _CPP,
    Language.PHP: _PHP,
    Language.KOTLIN: _KOTLIN,
    Language.RUBY: _RUBY,
}
"""The shape of every language the slicer can cut."""


def shape_of(language: Language) -> LanguageShape:
    """The shape of ``language``; ``KeyError`` for one the slicer does not support."""
    return SHAPES[language]
