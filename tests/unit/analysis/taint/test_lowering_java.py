"""The Java lowering: types, scopes and statements (E17-01)."""

from pathlib import Path

import pytest

from codekavach.analysis.taint.ir import (
    Assign,
    Branch,
    Const,
    IRFunction,
    Loop,
    Op,
    Place,
    Raise,
    Return,
    Unknown,
)
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models import Language
from tests.support.taint import calls, flows_of, function_of, lower_source, statements

JAVA = Language.JAVA
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "taint" / "java"


def method(body: str, imports: str = "", params: str = "", members: str = "") -> IRFunction:
    """The method ``h`` of a class ``C`` of the package ``app``."""
    code = f"package app;\n{imports}\nclass C {{\n{members}\nvoid h({params}) {{\n{body}\n}}\n}}\n"
    return function_of(lower_source(code, JAVA), "C.h")


def symbols(function: IRFunction) -> list[str | None]:
    return [call.callee.symbol for call in calls(function)]


@pytest.mark.parametrize(
    ("imports", "params", "body", "symbol"),
    [
        (
            "import java.sql.Statement;",
            "Statement s",
            "s.execute(q);",
            "java.sql.Statement.execute",
        ),
        ("import java.sql.*;", "Statement s", "s.execute(q);", "*.Statement.execute"),
        ("", "java.sql.Statement s", "s.execute(q);", "java.sql.Statement.execute"),
        ("", "Statement s", "s.execute(q);", "app.Statement.execute"),
        ("", "String s", "s.trim();", "java.lang.String.trim"),
        ("", "", "Math.abs(1);", "java.lang.Math.abs"),
        ("import static app.Sql.quote;", "", "quote(q);", "app.Sql.quote"),
        ("", "", "java.nio.file.Files.delete(p);", "java.nio.file.Files.delete"),
        ("import java.util.List;", "List<String> all", "all.size();", "java.util.List.size"),
    ],
)
def test_the_declared_type_of_the_object_names_the_method(
    imports: str, params: str, body: str, symbol: str
) -> None:
    assert symbols(method(body, imports, params)) == [symbol]


def test_the_type_of_a_chain_follows_what_library_methods_return() -> None:
    found = method(
        "var made = source.getConnection();\nmade.createStatement().executeQuery(q);",
        "import javax.sql.DataSource;",
        members="DataSource source;",
    )
    assert symbols(found)[-1] == "java.sql.Statement.executeQuery"
    assert calls(found)[-1].callee.text == "made.createStatement().executeQuery"


def test_a_variable_hides_a_field_and_a_field_needs_no_this() -> None:
    found = method("use(name);\nString name = other;\nuse(name);", members="String name, other;")
    first, second = calls(found)
    assert first.args == (Place(base="this", steps=(".name",)),)
    assert second.args == (Place(base="name"),)


def test_a_class_of_the_file_and_an_inherited_method_keep_their_own_names() -> None:
    code = (
        "class Base { void run(String q) {} }\nclass Job extends Base { }\n"
        "class C { void h(Job job) { job.run(q); this.h(job); h(job); } }\n"
    )
    found = function_of(lower_source(code, JAVA), "C.h")
    assert symbols(found) == ["Base.run", "C.h", "C.h"]
    assert [call.receiver for call in calls(found)][1:] == [Place(base="this")] * 2


def test_string_building_is_an_operation_or_a_call_that_changes_the_builder() -> None:
    found = method(
        'String s = "a" + b + c;\ns += d;\n'
        "StringBuilder x = new StringBuilder();\nx.append(b).append(c);",
        params="String b, String c, String d",
    )
    joined = [s.value for s in statements(found) if isinstance(s, Assign)]
    assert [len(v.operands) for v in joined if isinstance(v, Op) and v.style == "concat"] == [3, 2]
    appended = [call for call in calls(found) if call.callee.text.endswith("append")]
    assert [call.receiver for call in appended] == [Place(base="x")] * 2
    assert [call.result for call in appended] == [None, None]


def test_a_conversion_to_a_declared_number_is_written_as_one() -> None:
    found = method("long n = (Long) o;\nreturn;", params="Object o")
    assert [(c.callee.text, c.callee.symbol) for c in calls(found)] == [("int", None)] * 2


def test_statements_become_branches_loops_and_handlers() -> None:
    found = method(
        "for (int i = 0; i < 3; i++) { if (i > 1) continue; use(i); }\n"
        "for (String s : all) use(s);\nwhile (go()) { break; }\ndo { use(1); } while (go());\n"
        "try (Reader r = open()) { r.read(); } catch (IOException | Error e) { throw e; }\n"
        "finally { done(); }\nsynchronized (this) { use(2); }\nouter: use(3);",
        params="String[] all",
    )
    kinds = [type(s) for s in statements(found)]
    assert kinds.count(Loop) == 4
    assert {Branch, Raise} <= set(kinds)
    assert Unknown not in kinds
    read = next(call for call in calls(found) if call.callee.text == "r.read")
    assert read.handler is not None
    ids = {block.id for block in found.blocks}
    for stmt in statements(found):
        if isinstance(stmt, Branch):
            assert {stmt.then_block, stmt.else_block} <= ids


def test_both_forms_of_switch_give_every_value() -> None:
    found = method(
        "String q = switch (k) { case 1 -> a; case 2 -> { yield b; } default -> c; };\n"
        "switch (k) { case 1: q = a; default: use(q); }",
        params="int k, String a, String b, String c",
    )
    result = next(
        s.value for s in statements(found) if isinstance(s, Assign) and s.target.text == "q"
    )
    given = {
        s.value.text
        for s in statements(found)
        if isinstance(s, Assign) and s.target == result and isinstance(s.value, Place)
    }
    assert given == {"a", "b", "c"}


def test_a_pattern_variable_stands_for_the_tested_value() -> None:
    found = method("if (o instanceof String s) { use(s); }", params="Object o")
    bound = next(s for s in statements(found) if isinstance(s, Assign) and s.target.text == "s")
    assert bound.value == Place(base="o")


def test_a_lambda_sees_the_variables_around_it_and_the_elements_it_is_given() -> None:
    code = "class C { void h(List<String> all, String p) { all.forEach(x -> use(p + x)); } }\n"
    module = lower_source(code, JAVA)
    inner = function_of(module, "C.h.<callback1>")
    assert inner.params == ()
    assert inner.captured == ("p", "x")
    element = next(s for s in statements(function_of(module, "C.h")) if isinstance(s, Assign))
    assert element.value == Place(base="all", steps=("[*]",))


def test_the_methods_of_an_anonymous_class_belong_to_it() -> None:
    code = (
        "class C { void h(String p) { run(new Runnable() { public void run() { use(p); } }); } }\n"
    )
    module = lower_source(code, JAVA)
    inner = function_of(module, "C.h.<anonymous1>.run")
    assert inner.captured == ("p",)
    assert next(c for c in module.classes if c.name == "C.h.<anonymous1>").bases == ("Runnable",)


def test_members_are_collected_with_what_the_other_files_need() -> None:
    code = (
        "package app;\nimport java.sql.Connection;\n"
        "interface Store extends Closeable { void save(String x); }\n"
        "enum Kind { A, B; String label() { return name(); } }\n"
        "record Filter(String column, int limit) {}\n"
        "class C extends Base implements Store {\n"
        "  private final Connection conn; static String SQL = build();\n"
        "  C(Connection conn) { this.conn = conn; }\n"
        "  C() { this(null); }\n"
        "  public void save(String x) {}\n  private void hide(@Clean String x) {}\n"
        "  void save(String x, String y) {}\n  class Inner { void go() { save(x); } }\n}\n"
    )
    module = lower_source(code, JAVA)
    assert module.package == "app"
    found = {item.name: item for item in module.classes}
    assert found["Store"].abstract == ("save",)
    assert found["Store"].bases == ("Closeable",)
    assert found["Kind"].bases == ("Enum",)
    assert found["Filter"].fields == (("column", "String"), ("limit", "int"))
    assert found["C"].bases == ("Base", "Store")
    assert found["C"].library_fields[0] == ("conn", "java.sql.Connection")
    names = [function.qualname for function in module.functions]
    assert {"C.<init>", "C.constructor", "C.constructor~2", "C.save~2", "C.Inner.go"} <= set(names)
    assert [f.qualname for f in module.functions if f.hidden] == [
        "Filter.constructor", "Filter.column", "Filter.limit",
        "C.<init>", "C.constructor", "C.constructor~2", "C.hide",
    ]  # fmt: skip
    assert function_of(module, "C.hide").signature[0].decorators == ("Clean",)
    assert symbols(function_of(module, "C.Inner.go")) == ["C.save"]


def test_the_accessors_that_lombok_writes_are_added() -> None:
    code = (
        "@lombok.Data class A { String name; final int size; static int all; boolean isOpen; }\n"
        "class B { @Getter(AccessLevel.PUBLIC) String x; String y; }\n"
        "@Getter @Setter class C { String z; String getZ() { return null; } }\n"
        "record R(String a) { String a() { return null; } }\n"
    )
    module = lower_source(code, JAVA)
    names = [f.qualname for f in module.functions if f.hidden and f.name != "constructor"]
    assert names == [
        "A.getName", "A.setName", "A.getSize", "A.isOpen", "A.setOpen", "B.getX", "C.setZ",
    ]  # fmt: skip
    (given,) = function_of(module, "A.setOpen").signature
    assert (given.name, given.annotation) == ("isOpen", "boolean")


def test_a_return_of_a_declared_number_returns_no_text() -> None:
    code = "class C { int h(String x) { return parse(x); }\n String k(String x) { return x; } }\n"
    module = lower_source(code, JAVA)
    assert [c.callee.text for c in calls(function_of(module, "C.h"))] == ["this.parse", "int"]
    given = [s.value for s in statements(function_of(module, "C.k")) if isinstance(s, Return)]
    assert given[0] == Place(base="x")


def test_what_runs_is_told_apart_from_what_a_program_is_given() -> None:
    found = method(
        'new ProcessBuilder("git", "clone", url);\nnew ProcessBuilder("/bin/sh", "-c", url);',
        params="String url",
    )
    plain, shell = calls(found)
    assert [type(arg) for arg in plain.args] == [Const]
    assert shell.args[-1] == Place(base="url")


@pytest.mark.parametrize("path", sorted(FIXTURES.rglob("*.java")), ids=lambda path: path.stem)
def test_cut_and_garbled_files_are_lowered_without_an_error(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for size in range(0, len(text), max(1, len(text) // 25)):
        module = lower_source(text[:size], JAVA)
        assert module.functions[0].qualname == "<module>"
        lower_source(text[size:].replace("(", "", 3), JAVA)


def test_a_function_over_the_cap_is_skipped_and_the_others_are_not() -> None:
    settings = TaintSettings(max_function_nodes=100)
    long = " ".join("use(a + b);" for _ in range(200))
    code = f"class C {{ void big() {{ {long} }} void small() {{ use(a); }} }}\n"
    module = lower_source(code, JAVA, settings)
    assert function_of(module, "C.big").skipped_reason == "max_function_nodes"
    assert function_of(module, "C.small").is_analysed


def test_lowering_is_deterministic() -> None:
    code = (FIXTURES / "language" / "Shapes.java").read_text(encoding="utf-8")
    assert lower_source(code, JAVA) == lower_source(code, JAVA)


def test_a_method_name_alone_is_no_match_when_the_type_is_known_or_needed() -> None:
    head = "import jakarta.servlet.http.HttpServletRequest;\nimport java.sql.*;\nclass C {\n"
    code = (
        "void h(HttpServletRequest r, Statement s, Game g) {\n"
        '  String q = r.getParameter("q");\n  g.execute(q);\n  lookup().execute(q);\n'
        "  lookup().executeQuery(q);\n  s.execute(q);\n}\n}\n"
    )
    found = [flow.sink_location.start_line for _, flow in flows_of(head + code, JAVA)]
    assert found == [8, 9]
