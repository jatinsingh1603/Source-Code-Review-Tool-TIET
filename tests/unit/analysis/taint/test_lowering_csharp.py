"""The C# lowering: types, usings, properties and what a call runs (E17-01)."""

from pathlib import Path

import pytest

from codekavach.analysis.taint.defuse import places_in
from codekavach.analysis.taint.ir import (
    Assign,
    Branch,
    Const,
    IRFunction,
    Loop,
    Place,
    Raise,
    Return,
    Unknown,
)
from codekavach.core.models import Language
from tests.support.taint import calls, flows_of, function_of, lower_source, statements

CSHARP = Language.CSHARP
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "taint" / "csharp"


def function(body: str, usings: str = "", params: str = "", members: str = "") -> IRFunction:
    """The method ``C.H`` of a file."""
    named = "".join(f"using {line};\n" for line in usings.split(";") if line)
    code = f"{named}class C {{\n{members}\nvoid H({params}) {{\n{body}\n}}\n}}\n"
    return function_of(lower_source(code, CSHARP), "C.H")


def symbols(found: IRFunction) -> list[str | None]:
    return [call.callee.symbol for call in calls(found)]


@pytest.mark.parametrize(
    ("usings", "params", "body", "symbol"),
    [
        ("System.IO", "", "File.Delete(p);", "*.File.Delete"),
        ("", "", "System.IO.File.Delete(p);", "System.IO.File.Delete"),
        ("", "", "global::System.IO.File.Delete(p);", "System.IO.File.Delete"),
        ("Disk = System.IO.File", "", "Disk.Delete(p);", "System.IO.File.Delete"),
        ("static System.IO.File", "", "Delete(p);", "System.IO.File.Delete"),
        ("static System.Math", "", "Abs(p);", "System.Math.Abs"),
        ("static System.Math;static System.Console", "", "WriteLine(p);",
         "System.Console.WriteLine"),
        ("static System.Math;static System.Console", "", "Abs(p);", "System.Math.Abs"),
        ("", "SqlConnection? db", "db.CreateCommand().Prepare();", "*.SqlCommand.Prepare"),
        ("", "Task<SqlCommand> run", "(await run).Prepare();", "*.SqlCommand.Prepare"),
        ("", "HttpContext c", "c.Request.ReadFormAsync();", "*.HttpRequest.ReadFormAsync"),
        ("", "", "SqlCommand c = new(q); c.Prepare();", "*.SqlCommand.Prepare"),
        ("", "object o", "if (o is SqlCommand c) { c.Prepare(); }", "*.SqlCommand.Prepare"),
        ("", "object o", "(o as SqlCommand)!.Prepare();", "*.SqlCommand.Prepare"),
        ("", "SqlCommand c", "c?.Prepare();", "*.SqlCommand.Prepare"),
        ("", "", "unknown.Prepare();", None),
        ("", "IDbConnection db", "db.Query<Item>(q);", "Dapper.SqlMapper.Query"),
        ("", "Shop shop", "shop.Items.FromSqlRaw(q);",
         "Microsoft.EntityFrameworkCore.RelationalQueryableExtensions.FromSqlRaw"),
    ],
)  # fmt: skip
def test_the_declared_type_or_the_using_names_the_method(
    usings: str, params: str, body: str, symbol: str | None
) -> None:
    assert symbols(function(body, usings, params))[-1] == symbol


def test_a_method_of_the_class_comes_before_one_of_a_using_static() -> None:
    found = function("Abs(1); Round(2);", "static System.Math", members="int Abs(int x) => x;")
    assert symbols(found) == ["C.Abs", "System.Math.Round"]


def test_a_method_of_the_class_around_an_inner_class_can_be_called_from_it() -> None:
    code = (
        "class A { static void F(int x) {} class B { void G() { F(1); this.H(); } void H() {} } }"
    )
    assert symbols(function_of(lower_source(code, CSHARP), "A.B.G")) == ["A.F", "A.B.H"]


@pytest.mark.parametrize(
    ("body", "count"),
    [
        ("var id = Request.Query[\"id\"]; System.IO.File.Delete(id);", 1),
        ("var id = int.Parse(Request.Query[\"id\"]); System.IO.File.Delete($\"{id}\");", 0),
        ("Guid.TryParse(Request.Query[\"id\"], out var id); System.IO.File.Delete($\"{id}\");", 0),
        ("var id = Convert.ToInt32(Request.Query[\"id\"]); System.IO.File.Delete($\"{id}\");", 0),
        ("var id = Request.Query[\"id\"]; System.IO.File.Delete(id.Count.ToString());", 0),
        ("var id = Request[\"id\"]; System.IO.File.Delete(id);", 1),
        ("var c = new SqlCommand(); c.CommandText = Request.Query[\"q\"];", 1),
        ("var c = new SqlCommand { CommandText = Request.Query[\"q\"] };", 1),
        ("c.Execute(Request.Query[\"q\"]);", 0),
        ("Process.Start(\"git\", new[] { \"log\", Request.Query[\"q\"].ToString() });", 0),
        ("Process.Start(\"sh\", new[] { \"-c\", Request.Query[\"q\"].ToString() });", 1),
        ("Process.Start(\"git\", \"log \" + Request.Query[\"q\"]);", 1),
        ("var r = new StreamReader(Request.Body);", 0),
        ("var x = new XmlDocument(); x.Load(Request.Body);", 0),
        ("var x = new XmlDocument { XmlResolver = new XmlUrlResolver() };x.Load(Request.Body);", 1),
        ("Content(Request.Query[\"q\"], \"text/plain\");", 0),
        ("Content(Request.Query[\"q\"], \"text/html; charset=utf-8\");", 1),
        ("db.Database.SqlQuery<int>($\"SELECT {Request.Query[\"q\"]}\");", 0),
        ("db.Database.ExecuteSqlRaw($\"SELECT {Request.Query[\"q\"]}\");", 1),
        ("if (Url.IsLocalUrl(Request.Query[\"u\"])) { Redirect(Request.Query[\"u\"]); }", 0),
        ("if (!Url.IsLocalUrl(Request.Query[\"u\"])) { Redirect(Request.Query[\"u\"]); }", 1),
    ],
)  # fmt: skip
def test_what_is_outside_data_and_what_makes_it_harmless(body: str, count: int) -> None:
    code = f"class HomeController : Controller {{ private void H() {{\n{body}\n}} }}"
    assert len(flows_of(code, CSHARP)) == count


def test_an_interpolated_string_is_finished_text_in_the_earlier_entity_framework() -> None:
    body = (
        "class HomeController : Controller { private void H() {\n"
        'db.Database.SqlQuery<int>($"SELECT {Request.Query["q"]}");\n} }'
    )
    assert not flows_of(f"using Microsoft.EntityFrameworkCore;\n{body}", CSHARP)
    assert len(flows_of(f"using System.Data.Entity;\n{body}", CSHARP)) == 1


def test_statements_become_branches_and_loops() -> None:
    found = function(
        "foreach (var (k, v) in m) { if (k == null) continue; use(v); }\n"
        "for (int i = 0; i < 3; i++) { }\nwhile (more()) { break; }\ndo { a(); } while (b());\n"
        "switch (x) { case 1: c(); break; default: d(); break; }\n"
        "using (var r = open()) { e(); }\nlock (o) { f(); }\n"
        "try { g(); } catch (Exception p) when (p.Message != null) { throw; } finally { z(); }\n"
        "#if DEBUG\ny();\n#endif\nlabel: w();\ncheck: return;"
    )
    kinds = [type(statement) for statement in statements(found)]
    assert kinds.count(Loop) == 4
    assert kinds.count(Raise) == 1
    assert kinds.count(Branch) == 2
    assert Unknown not in kinds
    names = {call.callee.text.rpartition(".")[2] for call in calls(found)}
    assert names == set("abcdefgwyz") | {"use", "more", "open"}


def test_a_class_is_read_with_its_properties_and_primary_constructor() -> None:
    code = (
        "namespace A.B;\npublic record Item(string Name, int Size) { public string Note = Name; }\n"
        "public class Shop(SqlConnection db) : Base<Item>, IShop {\n"
        "  public string Title { get => _t.Trim(); set { _t = value; } }\n  string _t;\n"
        '  public Shop() : this(null) { }\n  [Obsolete("x")] public void Run([FromQuery] string q,'
        " params string[] rest) { }\n  static void S() { }\n  public abstract void D();\n}\n"
        "enum Kind { One }\n"
    )
    module = lower_source(code, CSHARP)
    assert module.package == "A.B"
    classes = {item.name: item for item in module.classes}
    assert classes["Item"].fields == (("Name", "string"), ("Size", "int"), ("Note", "string"))
    assert classes["Shop"].bases == ("Base<Item>", "IShop")
    assert classes["Shop"].library_fields == (("db", "*.SqlConnection"), ("Title", "System.String"),
                                              ("_t", "System.String"))  # fmt: skip
    assert classes["Shop"].abstract == ("D",)
    assert classes["Kind"].bases == ("Enum",)
    hidden = {f.qualname: f.hidden for f in module.functions if f.method_of}
    assert hidden == {
        "Item.constructor": True, "Shop.constructor": True, "Shop.constructor~2": True,
        "Shop.get_Title": True, "Shop.set_Title": True, "Shop.Run": False, "Shop.S": True,
    }  # fmt: skip
    targets = [
        statement.target.text
        for statement in statements(function_of(module, "Item.constructor"))
        if isinstance(statement, Assign)
    ]
    assert targets == ["this.Name", "this.Size", "this.Note"]
    run = function_of(module, "Shop.Run")
    assert run.decorators == ('Obsolete("x")',)
    assert [(p.name, p.annotation, p.rest) for p in run.signature] == [
        ("q", "string", False), ("rest", "string[]", True),
    ]  # fmt: skip
    assert run.signature[0].decorators == ("FromQuery",)


def test_what_a_condition_of_the_compiler_encloses_is_read() -> None:
    code = (
        "namespace N {\n#if NET8\nusing static System.IO.File;\n#endif\n"
        "class C {\n#if DEBUG\n  int F() { Delete(p); }\n#else\n  int G() { H(); }\n#endif\n}\n"
        "#if X\nclass D { }\n#endif\n}\n"
    )
    module = lower_source(code, CSHARP)
    assert {item.name for item in module.classes} == {"C", "D"}
    assert symbols(function_of(module, "C.F")) == ["System.IO.File.Delete"]
    assert function_of(module, "C.G").method_of == "C"


def test_a_local_function_can_be_called_before_it_is_declared() -> None:
    code = "class C { string H(string a) { return F(a); string F(string x) => x + a; } }"
    module = lower_source(code, CSHARP)
    assert calls(function_of(module, "C.H"))[0].callee.text == "F"
    inner = function_of(module, "C.H.F")
    assert inner.params == ("x",)
    assert inner.captured == ("a",)


def test_statements_outside_of_a_class_are_the_program() -> None:
    module = lower_source('var app = Build();\napp.MapGet("/", (string q) => q);\n', CSHARP)
    assert [call.callee.text for call in calls(module.functions[0])][:1] == ["Build"]
    assert module.functions[1].params == ("q",)


def test_named_arguments_keep_their_name() -> None:
    call = calls(function("x.Run(a, limit: b);"))[0]
    assert len(call.args) == 1
    assert [name for name, _ in call.kwargs] == ["limit"]


def test_a_page_property_that_the_request_fills_is_written_before_the_handler() -> None:
    code = (
        "class SearchModel : PageModel {\n  [BindProperty] public string Term { get; set; }\n"
        "  public string Other { get; set; }\n  public void OnPost() { }\n"
        "  public void Help() { }\n}\n"
    )
    module = lower_source(code, CSHARP)
    first = statements(function_of(module, "SearchModel.OnPost"))[0]
    assert isinstance(first, Assign)
    assert (first.target.text, first.value) == (
        "this.Term", Place(base="Request", steps=(".Form", "[*]"))
    )  # fmt: skip
    assert isinstance(statements(function_of(module, "SearchModel.Help"))[0], Return)


def test_text_in_any_kind_of_quotes_is_read() -> None:
    found = function('a("x"); b(@"C:\\t"); c("""y"""); d($"z"); e($@"v{n}"); f(\'q\');')
    shapes = [call.args[0].shape for call in calls(found) if isinstance(call.args[0], Const)]
    assert shapes == ["x", "C:\\t", "y", "z", "q"]
    assert len(places_in(calls(found)[4].args[0])) == 1


@pytest.mark.parametrize("path", sorted(FIXTURES.rglob("*.cs")), ids=lambda path: path.stem)
def test_cut_and_garbled_files_are_lowered_without_an_error(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for size in range(0, len(text), max(1, len(text) // 25)):
        module = lower_source(text[:size], CSHARP)
        assert module.functions[0].qualname == "<module>"
        lower_source(text[size:].replace("(", "", 3), CSHARP)


def test_lowering_is_deterministic() -> None:
    code = (FIXTURES / "language" / "Shapes.cs").read_text(encoding="utf-8")
    assert lower_source(code, CSHARP) == lower_source(code, CSHARP)


def test_a_name_declared_in_an_argument_is_a_variable_and_no_member_of_the_class() -> None:
    code = (
        "class A { void M(string s) {\n  Uri.TryCreate(s, UriKind.Absolute, out var made);\n"
        "  (string left, var right) = Split(s);\n  Use(made, left, right);\n} }\n"
    )
    (used,) = [
        c
        for c in calls(function_of(lower_source(code, Language.CSHARP), "A.M"))
        if c.callee.text.endswith("Use")
    ]
    assert [arg.text for arg in used.args if isinstance(arg, Place)] == ["made", "left", "right"]
