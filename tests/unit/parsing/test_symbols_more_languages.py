"""Scoping rules of the Kotlin, PHP, C#, Ruby, C and C++ symbol tables, one test per rule (E07-05b).

Each test pins one rule the issue lists for a language: where a name binds, which scope a construct
opens, and which occurrences no lexical lookup can resolve (``scope_id == -1``).
"""

from textwrap import dedent

import pytest

from codekavach.core.models import Language
from codekavach.parsing.symbols import SymbolTable
from tests.support.symbols import named, scope_ids, table_of


def _table(language: Language, source: str) -> SymbolTable:
    return table_of(language, dedent(source).lstrip("\n"))[1]


def _scope_kind(table: SymbolTable, scope_id: int) -> str:
    return str(table.scopes[scope_id].kind)


# --- Kotlin --------------------------------------------------------------------------------


def test_kotlin_top_level_declarations_bind_in_the_module_scope() -> None:
    table = _table(Language.KOTLIN, "val top = 3\nfun f() = top\n")
    assert scope_ids(table, "top") == [0, 0]
    assert named(table, "f")[0].kind == "function"


def test_kotlin_companion_members_bind_in_the_companion_body() -> None:
    table = _table(
        Language.KOTLIN,
        """
        class A {
            companion object {
                val shared = 1
                fun make() = shared
            }
        }
        """,
    )
    shared = scope_ids(table, "shared")
    assert len(set(shared)) == 1
    assert _scope_kind(table, shared[0]) == "class"
    assert table.scopes[shared[0]].parent_id == scope_ids(table, "A")[0] + 1


def test_kotlin_an_extension_function_binds_its_name_and_parameters() -> None:
    table = _table(Language.KOTLIN, "class P\nfun P.shift(dx: Int) = dx + 1\n")
    assert named(table, "shift")[0].scope_id == 0
    dx = scope_ids(table, "dx")
    assert len(set(dx)) == 1 and _scope_kind(table, dx[0]) == "function"
    assert named(table, "P")[1].is_definition is False


def test_kotlin_a_lambda_opens_a_scope_and_implicit_it_stays_unresolved() -> None:
    table = _table(
        Language.KOTLIN,
        "fun f(xs: List<Int>) = xs.map { it + 1 }.filter { v -> v > 1 }\n",
    )
    assert scope_ids(table, "it") == [-1]
    v = scope_ids(table, "v")
    assert len(set(v)) == 1 and _scope_kind(table, v[0]) == "function"
    assert v[0] != scope_ids(table, "xs")[0]


def test_kotlin_destructuring_declares_every_component() -> None:
    table = _table(
        Language.KOTLIN,
        "fun f(): Int {\n    val (p, q) = Pair(1, 2)\n    return p + q\n}\n",
    )
    assert scope_ids(table, "p") == scope_ids(table, "q")
    assert named(table, "p")[0].is_definition


# --- PHP -----------------------------------------------------------------------------------


def test_php_a_function_has_no_block_scope() -> None:
    table = _table(
        Language.PHP,
        "<?php\nfunction f($a) {\n    if ($a) { $inner = 2; }\n    return $inner;\n}\n",
    )
    inner = scope_ids(table, "inner")
    assert len(set(inner)) == 1
    assert inner[0] == scope_ids(table, "a")[0]


def test_php_global_binds_to_the_module_scope() -> None:
    table = _table(
        Language.PHP, "<?php\n$g = 1;\nfunction f() {\n    global $g;\n    return $g;\n}\n"
    )
    assert scope_ids(table, "g") == [0, 0, 0]


def test_php_static_declares_a_function_local() -> None:
    table = _table(Language.PHP, "<?php\nfunction f() {\n    static $n = 0;\n    return $n;\n}\n")
    n = scope_ids(table, "n")
    assert len(set(n)) == 1 and _scope_kind(table, n[0]) == "function"


def test_php_closure_parameters_are_local_and_use_captures_the_outer_name() -> None:
    table = _table(
        Language.PHP,
        "<?php\nfunction f($a) {\n    return function ($x) use ($a) { return $x + $a; };\n}\n",
    )
    a = scope_ids(table, "a")
    assert len(set(a)) == 1
    x = scope_ids(table, "x")
    assert len(set(x)) == 1 and x[0] != a[0]


def test_php_class_members_bind_in_the_class_and_this_members_are_external() -> None:
    table = _table(
        Language.PHP,
        "<?php\nclass K {\n    private $prop;\n    function m() { return $this->prop; }\n}\n",
    )
    prop = named(table, "prop")
    assert prop[0].kind == "field" and _scope_kind(table, prop[0].scope_id) == "class"
    assert prop[1].scope_id == -1


# --- C# ------------------------------------------------------------------------------------


def test_csharp_a_block_opens_its_own_scope() -> None:
    table = _table(
        Language.CSHARP,
        "class K {\n    int M() {\n        { var x = 1; }\n        return 0;\n    }\n}\n",
    )
    x = scope_ids(table, "x")
    assert _scope_kind(table, x[0]) == "block"


def test_csharp_a_local_function_binds_in_its_method_and_has_its_own_parameters() -> None:
    table = _table(
        Language.CSHARP,
        """
        class K {
            int M(int a) {
                int Local(int b) => b + a;
                return Local(a);
            }
        }
        """,
    )
    local = scope_ids(table, "Local")
    assert len(set(local)) == 1 and local[0] == scope_ids(table, "a")[0]
    b = scope_ids(table, "b")
    assert table.scopes[b[0]].parent_id == local[0]


def test_csharp_a_pattern_variable_is_declared() -> None:
    table = _table(
        Language.CSHARP,
        "class K {\n    int M(object o) {\n        if (o is int n) { return n; }\n"
        "        return 0;\n    }\n}\n",
    )
    n = named(table, "n")
    assert n[0].is_definition and len({s.scope_id for s in n}) == 1


def test_csharp_a_using_declaration_declares_its_variable() -> None:
    table = _table(
        Language.CSHARP,
        "class K {\n    void M() {\n        using var r = Make();\n        r.Use();\n    }\n}\n",
    )
    r = named(table, "r")
    assert r[0].is_definition and r[0].scope_id >= 0


def test_csharp_a_lambda_opens_a_function_scope() -> None:
    table = _table(
        Language.CSHARP,
        "class K {\n    void M() {\n        System.Func<int, int> f = v => v + 1;\n    }\n}\n",
    )
    v = scope_ids(table, "v")
    assert len(set(v)) == 1 and _scope_kind(table, v[0]) == "function"
    assert v[0] != scope_ids(table, "f")[0]


# --- Ruby ----------------------------------------------------------------------------------


def test_ruby_top_level_locals_are_seen_by_the_top_level_only() -> None:
    table = _table(Language.RUBY, "total = 0\nputs total\n")
    assert scope_ids(table, "total") == [0, 0]


def test_ruby_a_block_has_its_own_locals_and_parameters() -> None:
    table = _table(
        Language.RUBY,
        "def m(xs)\n  y = 1\n  xs.each { |i; t| t = i + y }\nend\n",
    )
    i = scope_ids(table, "i")
    assert len(set(i)) == 1 and _scope_kind(table, i[0]) == "function"
    assert scope_ids(table, "t")[0] == i[0]
    assert scope_ids(table, "y")[1] != i[0]


def test_ruby_method_parameters_of_every_form_are_declared() -> None:
    table = _table(
        Language.RUBY,
        "def m(a, b = 1, *rest, key: 2, **opts, &blk)\n  a\nend\n",
    )
    for name in ("a", "b", "rest", "key", "opts", "blk"):
        assert named(table, name)[0].kind == "parameter", name


def test_ruby_instance_and_class_variables_bind_in_the_class_across_methods() -> None:
    table = _table(
        Language.RUBY,
        """
        class Account
          def initialize(v)
            @value = v
            @@count = 1
          end

          def read
            @value + @@count
          end
        end
        """,
    )
    value = scope_ids(table, "@value")
    assert len(set(value)) == 1 and _scope_kind(table, value[0]) == "class"
    assert named(table, "@value")[0].is_definition
    assert not named(table, "@value")[1].is_definition
    assert scope_ids(table, "@@count") == value


def test_ruby_a_receiver_call_is_external_and_a_bare_call_is_a_use() -> None:
    table = _table(Language.RUBY, "def helper; end\nhelper\nobj.helper\n")
    occurrences = named(table, "helper")
    assert [s.scope_id for s in occurrences][:2] == [0, 0]
    assert occurrences[2].scope_id == -1


# --- C -------------------------------------------------------------------------------------


def test_c_a_block_variable_shadows_the_function_local() -> None:
    table = _table(
        Language.C,
        "int f(int a) {\n  int x = a;\n  { int x = 2; }\n  return x;\n}\n",
    )
    x = scope_ids(table, "x")
    assert x[0] == x[2] and x[1] != x[0]
    assert _scope_kind(table, x[1]) == "block"


def test_c_a_for_initialiser_is_scoped_to_the_loop() -> None:
    table = _table(
        Language.C, "int f(int n) {\n  for (int i = 0; i < n; i++) { n += i; }\n  return n;\n}\n"
    )
    i = scope_ids(table, "i")
    assert len(set(i)) == 1 and _scope_kind(table, i[0]) == "block"


def test_c_struct_members_bind_in_the_struct() -> None:
    table = _table(Language.C, "struct s { int member; };\n")
    member = named(table, "member")[0]
    assert member.kind == "field" and _scope_kind(table, member.scope_id) == "class"


def test_c_parameters_bind_in_the_function_and_globals_in_the_file() -> None:
    table = _table(Language.C, "int g;\nint f(int a) { g = a; return g; }\n")
    assert set(scope_ids(table, "g")) == {0}
    a = scope_ids(table, "a")
    assert len(set(a)) == 1 and _scope_kind(table, a[0]) == "function"


# --- C++ -----------------------------------------------------------------------------------


def test_cpp_a_lambda_opens_a_scope_and_captures_name_the_outer_variables() -> None:
    table = _table(
        Language.CPP,
        "int f(int a) {\n  int b = 1;\n  auto l = [a, &b](int c) { return a + b + c; };\n"
        "  return l(2);\n}\n",
    )
    assert len(set(scope_ids(table, "a"))) == 1
    assert len(set(scope_ids(table, "b"))) == 1
    c = scope_ids(table, "c")
    assert _scope_kind(table, c[0]) == "function" and c[0] != scope_ids(table, "a")[0]


def test_cpp_class_members_bind_in_the_class() -> None:
    table = _table(
        Language.CPP,
        "class Box {\n  int value;\n public:\n  int get() const { return value; }\n};\n",
    )
    value = scope_ids(table, "value")
    assert len(set(value)) == 1 and _scope_kind(table, value[0]) == "class"


def test_cpp_a_namespace_shares_the_enclosing_scope() -> None:
    table = _table(
        Language.CPP, "namespace ns {\nint helper() { return 1; }\n}\nint f() { return 2; }\n"
    )
    assert named(table, "helper")[0].scope_id == named(table, "f")[0].scope_id == 0


def test_cpp_a_using_declaration_names_are_external() -> None:
    table = _table(Language.CPP, "void f() {\n  using std::string;\n}\n")
    assert scope_ids(table, "string") == [-1]


def test_cpp_a_template_parameter_is_declared_where_the_template_is() -> None:
    table = _table(Language.CPP, "template <typename T> T twice(T v) { return v + v; }\n")
    t = named(table, "T")
    assert t[0].is_definition
    assert len({s.scope_id for s in t}) == 1


@pytest.mark.parametrize(
    ("language", "source", "name"),
    [
        (Language.KOTLIN, "fun f() {\n    val x = 1\n    x\n}\n", "x"),
        (Language.PHP, "<?php\nfunction f() { $x = 1; return $x; }\n", "x"),
        (Language.CSHARP, "class K { void M() { var x = 1; x++; } }\n", "x"),
        (Language.RUBY, "def m\n  x = 1\n  x\nend\n", "x"),
        (Language.C, "void f(void) { int x = 1; x++; }\n", "x"),
        (Language.CPP, "void f() { int x = 1; x++; }\n", "x"),
    ],
)
def test_a_local_and_its_use_share_one_binding(language: Language, source: str, name: str) -> None:
    table = _table(language, source)
    ids = scope_ids(table, name)
    assert len(ids) == 2 and ids[0] == ids[1] and ids[0] > 0
