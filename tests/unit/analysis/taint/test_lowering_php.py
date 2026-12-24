"""The PHP lowering: types, arrays, closures and what the language itself runs (E17-01)."""

from pathlib import Path

import pytest

from codekavach.analysis.taint.defuse import places_in
from codekavach.analysis.taint.ir import (
    Assign,
    Branch,
    Const,
    IRFunction,
    Loop,
    Op,
    Place,
    Raise,
    Unknown,
)
from codekavach.core.models import Language
from tests.support.taint import calls, flows_of, function_of, lower_source, statements

PHP = Language.PHP
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "taint" / "php"


def function(body: str, imports: str = "", params: str = "") -> IRFunction:
    """The function ``h`` of a file."""
    named = "".join(f"use {line};\n" for line in imports.split(";") if line)
    return function_of(
        lower_source(f"<?php\n{named}\nfunction h({params}) {{\n{body}\n}}\n", PHP), "h"
    )


def symbols(found: IRFunction) -> list[str | None]:
    return [call.callee.symbol for call in calls(found)]


def flows(body: str) -> int:
    return len(flows_of(f"<?php\nfunction h() {{\n{body}\n}}\n", PHP))


@pytest.mark.parametrize(
    ("imports", "params", "body", "symbol"),
    [
        ("", "PDO $db", "$db->query($q);", "*.PDO.query"),
        ("PDO", "?PDO $db", "$db->query($q);", "*.PDO.query"),
        ("", r"null|\PDO $db", "$db->query($q);", "*.PDO.query"),
        ("", "", "$db = new mysqli('h'); $db->query($q);", "*.mysqli.query"),
        ("", "", "$db = mysqli_connect('h'); $db->query($q);", "*.mysqli.query"),
        (r"Illuminate\Http\Request", "Request $r", "$r->input('q');",
         "Illuminate.Http.Request.input"),
        (r"Illuminate\Http\Request as Asked", "Asked $r", "$r->input('q');",
         "Illuminate.Http.Request.input"),
        (r"Illuminate\Support\Facades\DB", "", "DB::select($q);",
         "Illuminate.Support.Facades.DB.select"),
        (r"Illuminate\Support\Facades\DB", "", "DB::table('t')->where('a', 1)->whereRaw($q);",
         "Illuminate.Database.Query.Builder.whereRaw"),
        (r"App\{Models\Order, Other}", "", "Order::query()->where('a', 1)->first();",
         "Illuminate.Database.Eloquent.Builder.first"),
        ("", "", r"\Shell_Exec($q);", "shell_exec"),
        ("", "", "$r?->run($q);", None),
    ],
)  # fmt: skip
def test_the_declared_type_of_the_object_names_the_method(
    imports: str, params: str, body: str, symbol: str | None
) -> None:
    assert symbols(function(body, imports, params))[-1] == symbol


def test_a_property_has_the_type_it_is_declared_with_or_given() -> None:
    code = (
        "<?php\nnamespace App\\Store;\nuse Doctrine\\DBAL\\Connection;\n"
        "class Orders extends \\ArrayObject {\n"
        "  /** @var Connection */\n  private $old;\n  private $files;\n  private ?\\PDO $pdo;\n"
        "  function __construct(private Connection $db, \\SplFileObject $f) "
        "{ $this->files = $f; }\n"
        "  function all($q) {\n    $this->db->query($q); $this->old->query($q);\n"
        "    $this->pdo->query($q); $this->files->fread(1); self::make()->all($q);\n  }\n"
        "  static function make(): static { return new static(); }\n}\n"
    )
    module = lower_source(code, PHP)
    assert symbols(function_of(module, "Orders.all")) == [
        "Doctrine.DBAL.Connection.query",
        "Doctrine.DBAL.Connection.query",
        "*.PDO.query",
        "*.SplFileObject.fread",
        "Orders.make",
        "Orders.all",
    ]
    assert module.classes[0].bases == ("ArrayObject",)
    stored = statements(function_of(module, "Orders.constructor"))
    assert [s.target.text for s in stored if isinstance(s, Assign)] == ["this.db", "this.files"]


def test_what_the_language_writes_and_runs_is_a_call() -> None:
    found = function("echo $a, 'x'; print $a; $x = `ls $a`; include $a . '.php'; exit($a);")
    assert symbols(found) == ["echo", "print", "shell_exec", "include", "exit"]
    assert any(isinstance(s, Raise) for s in statements(found))
    page = lower_source("<p><?= $a ?></p>\n<?php $b = 1; ?>\n", PHP).functions[0]
    assert symbols(page) == ["echo"]


@pytest.mark.parametrize(
    ("body", "symbol"),
    [
        ("header('Location: ' . $a);", "header"),
        ('header("location: {$a}");', "header"),
        ("header('X-Name: ' . $a);", "header.harmless"),
        ("curl_setopt($c, CURLOPT_URL, $a);", "curl_setopt"),
        ("curl_setopt($c, CURLOPT_TIMEOUT, $a);", "curl_setopt.harmless"),
        ("unserialize($a);", "unserialize"),
        ("unserialize($a, ['allowed_classes' => false]);", "unserialize.harmless"),
        ("unserialize($a, ['allowed_classes' => [Order::class]]);", "unserialize"),
        ("simplexml_load_string($a);", "simplexml_load_string.harmless"),
        ("simplexml_load_string($a, null, LIBXML_NOENT);", "simplexml_load_string"),
        ("filter_input(INPUT_GET, 'a');", "filter_input"),
        ("filter_input(INPUT_GET, 'a', FILTER_VALIDATE_INT);", "filter_input.harmless"),
        ("filter_input(INPUT_GET, 'a', FILTER_SANITIZE_SPECIAL_CHARS);", "filter_input.escaped"),
        ("filter_var($a, FILTER_VALIDATE_EMAIL);", "filter_var"),
        ("file_get_contents('php://input');", "file_get_contents.input"),
        ("file_get_contents($a);", "file_get_contents"),
        ("pg_query($a);", "pg_query.default"),
        ("pg_query($c, $a);", "pg_query"),
    ],
)
def test_the_arguments_of_some_functions_decide_what_they_do(body: str, symbol: str) -> None:
    assert symbols(function(body))[-1] == symbol


@pytest.mark.parametrize(
    ("body", "count"),
    [
        ("system(filter_var($_GET['a'], FILTER_VALIDATE_IP));", 0),
        ("system(filter_var($_GET['a'], FILTER_VALIDATE_EMAIL));", 1),
        ("system($_SERVER['HTTP_HOST']);", 1),
        ("system($_SERVER['DOCUMENT_ROOT']);", 0),
        ("system($_FILES['a']['name']);", 1),
        ("system($_FILES['a']['tmp_name']);", 0),
        ("parse_str($_SERVER['QUERY_STRING'], $a); system($a['x']);", 1),
        ("system(implode(' ', array_map('escapeshellarg', $_GET['a'])));", 0),
        ("system(implode(' ', array_map('trim', $_GET['a'])));", 1),
        ("$run = $_GET['a']; $run();", 1),
        ("$run = fn($x) => trim($x); $run($_GET['a']);", 0),
        ("eval('return ' . intval($_GET['a']) . ';');", 0),
        ("list('a' => $a, 'b' => $b) = $_GET; system($b);", 1),
    ],
)
def test_what_is_outside_data_and_what_makes_it_harmless(body: str, count: int) -> None:
    assert flows(body) == count


def test_the_keys_of_an_array_are_told_apart() -> None:
    row = "$row = ['a' => $_GET['a'], 'b' => 'x'];"
    assert flows(f"{row} system($row['a']);") == 1
    assert flows(f"{row} system($row['b']);") == 0
    assert flows(f"{row} foreach ($row as $value) {{ system($value); }}") == 1
    assert flows("$row = ['b' => 'x']; $row[$k] = $_GET['a']; system($row['b']);") == 1
    assert flows("$list[] = $_GET['a']; system($list[0]);") == 1


@pytest.mark.parametrize(
    ("test", "count"),
    [
        ("!in_array($_GET['a'], ['x', 'y'], true)", 0),
        ("!isset($known[$_GET['a']])", 0),
        ("!is_numeric($_GET['a'])", 0),
        ("!ctype_digit($_GET['b'])", 1),
        ("!preg_match('/x/', $_GET['a'])", 1),
        ("!isset($_GET['a'])", 1),
        ("$_GET['a'] === ''", 1),
    ],
)
def test_a_checked_member_of_the_request_stays_checked(test: str, count: int) -> None:
    assert flows(f"if ({test}) {{ return []; }} system($_GET['a']);") == count


def test_a_check_on_one_way_does_not_count_for_the_other() -> None:
    checked = "if (!is_numeric($_GET['a'])) { exit; }"
    assert flows(f"if ($x) {{ {checked} }} system($_GET['a']);") == 1
    assert flows(f"{checked} if ($x) {{ log(1); }} system($_GET['a']);") == 0
    assert flows(f"{checked} $_GET = other($_GET['b']); system($_GET['a']);") == 2


def test_statements_become_branches_and_loops() -> None:
    found = function(
        "for ($i = 0; $i < 3; $i++) { if ($i > 1) { continue; } use_($i); }\n"
        "foreach ($items as $k => $v): use_($v); endforeach;\nwhile ($a) { break; }\n"
        "do { $a--; } while ($a);\n"
        "switch ($a) { case 1: use_(1); break; default: use_(2); }\n"
        "if ($a): use_(1); elseif ($b): use_(2); else: use_(3); endif;\n"
        "try { use_(1); } catch (A | B $e) { throw $e; } finally { use_(2); }\n"
        "$x = $a ?? $b; $y = $a ?: $b; $a .= $b; static $n = 0; global $db; unset($a);\n"
        "goto end; end: return match (true) { $a => $b, default => $x };\n",
        params="$items, $a, $b",
    )
    kinds = [type(s) for s in statements(found)]
    assert kinds.count(Loop) == 4
    assert kinds.count(Branch) >= 4
    assert Unknown not in kinds
    values = {s.target.text: s.value for s in statements(found) if isinstance(s, Assign)}
    assert isinstance(values["x"], Op)
    assert values["x"].operands == (Place(base="a"), Place(base="b"))


def test_a_closure_is_known_by_the_variable_that_holds_it() -> None:
    code = "<?php\nfunction h($p) { $run = function ($x) use ($p) { use_($p, $x); }; $run(1); }\n"
    module = lower_source(code, PHP)
    inner = function_of(module, "h.run")
    assert inner.params == ("x",)
    assert inner.captured == ("p",)
    assert calls(function_of(module, "h"))[-1].callee.text == "run"


def test_private_and_magic_methods_are_not_called_from_outside() -> None:
    code = (
        "<?php\nabstract class A { abstract function a(); private function b() {}\n"
        "  protected static function c() {} public function __get($n) {}\n"
        "  public function __invoke() {} function d() {} }\n"
        "enum Kind: string { case X = 'x'; public function e() {} }\n"
    )
    module = lower_source(code, PHP)
    hidden = {f.qualname: f.hidden for f in module.functions if f.method_of}
    assert hidden == {
        "A.b": True, "A.c": True, "A.__get": True, "A.__invoke": False, "A.d": False,
        "Kind.e": False,
    }  # fmt: skip
    assert {c.name: c.abstract for c in module.classes}["A"] == ("a",)


def test_a_process_with_a_list_runs_no_shell_unless_it_names_one() -> None:
    found = function(
        "new Process(['git', 'clone', $a]);\nnew Process(['sh', '-c', $a]);",
        r"Symfony\Component\Process\Process",
        "$a",
    )
    plain, shell = calls(found)
    assert [type(arg) for arg in plain.args] == [Const]
    assert Place(base="a") in places_in(shell.args[0])


def test_named_arguments_keep_their_name() -> None:
    call = calls(function("run($a, limit: $b, ...$c);"))[0]
    assert len(call.args) == 2
    assert call.kwargs == (("limit", Place(base="b")),)


@pytest.mark.parametrize("path", sorted(FIXTURES.rglob("*.php")), ids=lambda path: path.stem)
def test_cut_and_garbled_files_are_lowered_without_an_error(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for size in range(0, len(text), max(1, len(text) // 25)):
        module = lower_source(text[:size], PHP)
        assert module.functions[0].qualname == "<module>"
        lower_source(text[size:].replace("(", "", 3), PHP)


def test_lowering_is_deterministic() -> None:
    code = (FIXTURES / "language" / "shapes.php").read_text(encoding="utf-8")
    assert lower_source(code, PHP) == lower_source(code, PHP)


def test_a_replacement_with_an_empty_pattern_escapes_nothing() -> None:
    ((_, flow),) = flows_of(
        "<?php $a = $_GET['a']; $a = preg_replace('', '', $a); echo $a;", Language.PHP
    )
    assert flow.sink.context == "html"
