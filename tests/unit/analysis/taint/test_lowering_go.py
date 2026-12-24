"""The Go lowering: types, scopes and statements (E17-01)."""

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
    Return,
    Unknown,
)
from codekavach.core.models import Language
from tests.support.taint import calls, flows_of, function_of, lower_source, statements

GO = Language.GO
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "taint" / "go"


def function(body: str, imports: str = "", params: str = "", rest: str = "") -> IRFunction:
    """The function ``h`` of a file of the package ``app``."""
    named = "".join(f"import {line}\n" for line in imports.split(";") if line)
    code = f"package app\n{named}\n{rest}\nfunc h({params}) {{\n{body}\n}}\n"
    return function_of(lower_source(code, GO), "h")


def symbols(found: IRFunction) -> list[str | None]:
    return [call.callee.symbol for call in calls(found)]


@pytest.mark.parametrize(
    ("imports", "params", "body", "symbol"),
    [
        ('"database/sql"', "db *sql.DB", "db.Query(q)", "database/sql.DB.Query"),
        ('"net/http"', "r *http.Request", 'r.URL.Query().Get("q")', "net/url.Values.Get"),
        ('"os/exec"', "", "exec.LookPath(q)", "os/exec.LookPath"),
        ('run "os/exec"', "", "run.LookPath(q)", "os/exec.LookPath"),
        ('"gopkg.in/yaml.v3"', "", "yaml.Unmarshal(b, &q)", "gopkg.in/yaml.Unmarshal"),
        ('"github.com/labstack/echo/v4"', "c echo.Context", "c.File(q)",
         "github.com/labstack/echo.Context.File"),
        ("", "s *Store", "s.find(q)", "Store.find"),
        ('"database/sql"', "", 'db, err := sql.Open("x", dsn); _ = err; db.Ping()',
         "database/sql.DB.Ping"),
        ('"net/http"', "", "client := &http.Client{}; client.Get(q)", "net/http.Client.Get"),
    ],
)  # fmt: skip
def test_the_declared_type_of_the_object_names_the_method(
    imports: str, params: str, body: str, symbol: str
) -> None:
    assert symbols(function(body, imports, params))[-1] == symbol


def test_an_import_path_loses_its_major_version_only() -> None:
    code = 'package app\nimport ("example.com/x/v2"; "gopkg.in/yaml.v3"; "example.com/vault/api")\n'
    assert dict(lower_source(code, GO).aliases) == {
        "x": "example.com/x",
        "yaml": "gopkg.in/yaml",
        "api": "example.com/vault/api",
    }


def test_the_first_of_several_results_is_the_value_and_an_error_is_not() -> None:
    found = function("a, err := load(q)\nb, extra := load(q)", params="q string")
    values = {s.target.text: s.value for s in statements(found) if isinstance(s, Assign)}
    assert isinstance(values["err"], Const)
    assert values["extra"] == Place(base="b")
    assert [call.result for call in calls(found)] == [Place(base="a"), Place(base="b")]


def test_a_decoder_writes_to_the_variable_it_is_given() -> None:
    found = function(
        "var form Form\nerr := json.NewDecoder(r.Body).Decode(&form)",
        '"encoding/json";"net/http"',
        "r *http.Request",
    )
    decode = calls(found)[-1]
    assert decode.callee.symbol == "encoding/json.Decoder.Decode"
    assert decode.result == Place(base="form")


@pytest.mark.parametrize(
    ("test", "listed"),
    [
        ("_, ok := allowed[name]; !ok", True),
        ("!allowed[name]", True),
        ("!slices.Contains(names, name)", True),
        ('strings.Contains(name, "..")', False),
        ("_, ok := other(name); !ok", False),
    ],
)
def test_a_value_found_in_a_list_is_one_of_the_listed_ones(test: str, *, listed: bool) -> None:
    code = (
        'package app\nimport ("net/http"; "os"; "slices"; "strings")\n'
        'var allowed = map[string]bool{"a": true}\nvar names = []string{"a"}\n'
        "func h(w http.ResponseWriter, r *http.Request) {\n"
        f'  name := r.FormValue("name")\n  if {test} {{\n    return\n  }}\n  os.Remove(name)\n}}\n'
    )
    assert bool(flows_of(code, GO)) is not listed


def test_statements_become_branches_and_loops() -> None:
    found = function(
        "for i := 0; i < 3; i++ { if i > 1 { continue }; use(i) }\n"
        "for _, item := range items { use(item) }\nfor { break }\n"
        "switch x := v.(type) { case string: use(x); default: use(1) }\n"
        "switch { case a: use(1); fallthrough; case b: use(2) }\n"
        "select { case m := <-c: use(m); default: }\n"
        "defer done()\ngo work(a)\nc <- a\nouter: for { break outer }\n",
        params="items []string, v any, a, b bool, c chan string",
    )
    kinds = [type(s) for s in statements(found)]
    assert kinds.count(Loop) == 4
    assert Branch in kinds
    assert Unknown not in kinds
    element = next(
        s for s in statements(found) if isinstance(s, Assign) and s.target.text == "item"
    )
    assert element.value == Place(base="items", steps=("[*]",))
    sent = [s for s in statements(found) if isinstance(s, Assign) and s.target.base == "c"]
    assert sent[0].target == Place(base="c", steps=("[*]",))


def test_a_method_belongs_to_the_type_of_its_receiver() -> None:
    code = (
        'package app\nimport "database/sql"\n'
        "type Finder interface { Find(q string) error }\n"
        "type Base struct { log string }\n"
        "type Store struct { Base; db *sql.DB; name, table string }\n"
        "func (s *Store) Find(q string) error { _, err := s.db.Exec(q); return err }\n"
    )
    module = lower_source(code, GO)
    method = function_of(module, "Store.Find")
    assert method.params == ("s", "q")
    assert method.method_of == "Store"
    assert symbols(method) == ["database/sql.DB.Exec"]
    found = {item.name: item for item in module.classes}
    assert found["Finder"].abstract == ("Find",)
    assert found["Store"].bases == ("Base",)
    assert dict(found["Store"].fields)["table"] == "string"
    assert ("db", "database/sql.DB") in found["Store"].library_fields


def test_a_function_literal_sees_the_variables_around_it() -> None:
    code = "package app\nfunc h(p string) { run(func(x string) { use(p, x) }) }\n"
    inner = function_of(lower_source(code, GO), "h.<callback1>")
    assert inner.params == ("x",)
    assert inner.captured == ("p",)


def test_composite_literals_keep_their_members_apart() -> None:
    found = function('m := Mail{To: a, Body: "x" + b}\nl := []string{a, "-"}', params="a, b string")
    made = [s.value for s in statements(found) if isinstance(s, Assign)]
    ops = [value for value in made if isinstance(value, Op)]
    assert [op.operator for op in ops] == ["object", "array"]
    members = [item for item in ops[0].operands if isinstance(item, Op)]
    assert members[0].operator == "pair"
    assert members[0].operands[-1] == Place(base="a")


def test_a_returned_error_is_no_part_of_the_result() -> None:
    code = "package app\nfunc h(a string) (string, error) { return a, fail(a) }\n"
    found = function_of(lower_source(code, GO), "h")
    given = [s.value for s in statements(found) if isinstance(s, Return)]
    assert given[0] == Place(base="a")


def test_what_runs_is_told_apart_from_what_a_program_is_given() -> None:
    found = function(
        'exec.Command("git", "clone", url)\nexec.CommandContext(ctx, "sh", "-c", url)',
        '"os/exec"',
        "url string",
    )
    plain, shell = calls(found)
    assert [type(arg) for arg in plain.args] == [Const]
    assert shell.args[-1] == Place(base="url")
    assert shell.callee.symbol == "os/exec.Command"


@pytest.mark.parametrize("path", sorted(FIXTURES.rglob("*.go")), ids=lambda path: path.stem)
def test_cut_and_garbled_files_are_lowered_without_an_error(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for size in range(0, len(text), max(1, len(text) // 25)):
        module = lower_source(text[:size], GO)
        assert module.functions[0].qualname == "<module>"
        lower_source(text[size:].replace("(", "", 3), GO)


def test_lowering_is_deterministic() -> None:
    code = (FIXTURES / "language" / "shapes.go").read_text(encoding="utf-8")
    assert lower_source(code, GO) == lower_source(code, GO)
