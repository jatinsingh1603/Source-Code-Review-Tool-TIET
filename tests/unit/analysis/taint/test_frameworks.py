"""Reading route texts and annotations for the parameters they narrow (E17-03)."""

import pytest

from codekavach.analysis.taint.frameworks import EntryPoint, _route_parameters
from codekavach.analysis.taint.interproc import ProjectIndex
from codekavach.core.models import Language
from tests.support.perf import processor_seconds
from tests.support.taint import entry_point, lower_source

NUMBER = {"sql", "shell", "nosql"}
TEXT = {"nosql"}  # a part of the address is text and never an object with an operator in it


@pytest.mark.parametrize("piece", ["{a:", "{a:{", "<a(", "<a", "(?P<", "(?:"])
def test_a_hostile_route_text_is_read_in_linear_time(piece: str) -> None:
    started = processor_seconds()
    _route_parameters([piece * 100_000])
    _route_parameters([piece * 600])
    assert processor_seconds() - started < 1.0


def test_route_parameters_and_what_their_converters_rule_out() -> None:
    known = _route_parameters([r"/<int(min=1):a>/<b>/{c:\d{4}}/{d:int}/(?P<e>x)"])
    assert known is not None
    assert {name: set(clears) & NUMBER for name, clears in known.items()} == {
        "a": NUMBER,
        "b": TEXT,
        "c": TEXT,
        "d": NUMBER,
        "e": TEXT,
    }


def test_a_parameter_is_only_as_narrow_as_its_widest_route() -> None:
    assert _route_parameters(["/a/<int:x>", "/b/<path:x>"]) == {"x": frozenset(TEXT)}


def _entries(code: str, language: Language, path: str) -> dict[str, EntryPoint]:
    index, module = ProjectIndex(), lower_source(code, language, path=path)
    index.add(module)
    found = {f.qualname: entry_point(index, path, f) for f in module.functions}
    return {name: entry for name, entry in found.items() if entry is not None}


def test_a_servlet_method_is_a_route_handler_and_its_request_the_source() -> None:
    code = (
        "import jakarta.servlet.http.*;\nclass Page extends HttpServlet {\n"
        "  protected void doGet(HttpServletRequest q, HttpServletResponse s) {}\n"
        "  void help(HttpServletRequest q) {}\n}\nclass Other { void doGet(String x) {} }\n"
    )
    found = _entries(code, Language.JAVA, "Page.java")
    assert {name: entry.kind for name, entry in found.items()} == {"Page.doGet": "http_handler"}
    assert not found["Page.doGet"].seeds  # the calls on the request say what is outside data


def test_a_parameter_the_framework_fills_is_no_outside_data() -> None:
    code = (
        "import org.springframework.web.bind.annotation.*;\nclass Page {\n"
        '  @GetMapping("/x")\n  Object show(@RequestParam String a, @CurrentUser String b,\n'
        "      Form c, @Valid Form d, HttpSession e, int f) { return a; }\n"
        "  Object help(String a) { return a; }\n}\n"
    )
    found = _entries(code, Language.JAVA, "Page.java")
    assert set(found) == {"Page.show"}
    assert {"a", "c", "d"} <= set(found["Page.show"].seeds) <= {"a", "c", "d", "f"}


def test_a_go_handler_is_known_by_the_types_of_its_parameters() -> None:
    code = (
        'package app\nimport (\n  "net/http"\n  "github.com/labstack/echo/v4"\n)\n'
        "type API struct{}\nfunc (a *API) get(w http.ResponseWriter, r *http.Request) {}\n"
        "func show(c echo.Context) error { return nil }\n"
        "func helper(r *http.Request) {}\nfunc other(w, r string) {}\n"
        'func routes() { http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {}) }\n'
    )
    found = _entries(code, Language.GO, "api/web.go")
    assert {name: entry.entry_id for name, entry in found.items()} == {
        "API.get": "go.http.handler",
        "show": "go.echo.handler",
        "routes.<callback1>": "go.http.handler",
    }


def test_a_php_controller_is_known_by_its_base_class_its_attribute_or_a_route() -> None:
    code = (
        "<?php\nnamespace App\\Http\\Controllers;\nuse App\\Http\\Order;\n"
        "class Page extends Controller {\n"
        "  public function show(string $a, ?int $b, Order $c, $d, array $e) {}\n"
        "  protected function help(string $a) {}\n  public static function __callStatic($a) {}\n}\n"
        "class Plain {\n  #[Route('/x')]\n  public function list(string $a) {}\n"
        "  public function other(string $a) {}\n}\n"
        "class Shop {\n  function store(string $a) {}\n  function __invoke(string $a) {}\n"
        "  function find(string $a) {}\n  function rest(string $a) {}\n}\n"
        "Route::post('/a', [Shop::class, 'store']);\nRoute::get('/b', Shop::class);\n"
        "Route::match(['get'], '/c', [Shop::class, 'find']);\n"
    )
    found = _entries(code, Language.PHP, "app/Http/Controllers/Page.php")
    assert {name: entry.entry_id for name, entry in found.items()} == {
        "Page.show": "php.controller.action",
        "Plain.list": "php.symfony.route",
        "Shop.store": "php.laravel.route",
        "Shop.__invoke": "php.laravel.route",
        "Shop.find": "php.laravel.route-match",
    }
    seeds = found["Page.show"].seeds  # a class comes from the container or the database
    assert {"a", "d", "e"} <= set(seeds) <= {"a", "b", "d", "e"}


def test_the_ways_aspnet_finds_a_handler_and_fills_its_parameters() -> None:
    code = (
        "using Microsoft.AspNetCore.Mvc;\n"
        "class PageController : Controller {\n"
        "  public object Show(string a, int b, IClock c, Form d, IFormFile e, List<string> f,"
        " ShopContext g) => a;\n"
        "  [NonAction] public object Skip(string a) => a;\n"
        "  private object Own(string a) => a;\n  public static object Fixed(string a) => a;\n}\n"
        'class Plain {\n  [HttpGet("{a:guid}")] object Get(string a, [FromServices] string b,'
        " [Required] string c) => a;\n  object Other(string a) => a;\n}\n"
        "class ListModel : PageModel {\n  public void OnGetItems(string a) { }\n"
        "  public void Fill(string a) { }\n}\n"
        "class Chat : Hub { public void Send(string text) { } }\n"
        "class Paid : IConsumer<Order> { public void Consume(ConsumeContext<Order> c) { } }\n"
        "class Routes { void Map(WebApplication app) {\n"
        '    app.MapGet("{a}", (string a, IClock c) => a); app.MapPost("/b", Save);\n'
        "    cache.MapGet(1);\n  }\n  object Save(Form form) => form;\n}\n"
    )
    found = _entries(code, Language.CSHARP, "Page.cs")
    assert {name: entry.entry_id for name, entry in found.items()} == {
        "PageController.Show": "csharp.aspnet.controller-action",
        "Plain.Get": "csharp.aspnet.action",
        "ListModel.OnGetItems": "csharp.aspnet.page-handler",
        "Chat.Send": "csharp.aspnet.hub-method",
        "Paid.Consume": "csharp.aspnet.consumer",
        "Routes.Map.<callback1>": "csharp.aspnet.map-get",
        "Routes.Save": "csharp.aspnet.map-post",
    }
    show = found["PageController.Show"].seeds
    assert set(show) == {"a", "b", "d", "f"}  # an upload is no text; its name is a source
    assert show["b"].clears >= NUMBER
    get = found["Plain.Get"].seeds
    assert set(get) == {"a", "c"}
    assert get["a"].clears >= NUMBER
    assert found["Chat.Send"].kind == found["Paid.Consume"].kind == "message_consumer"
    assert set(found["Routes.Map.<callback1>"].seeds) == {"a"}


def test_route_constraints_may_have_arguments_and_be_optional() -> None:
    known = _route_parameters(["/{a:int:min(1)}/{b:long?}/{c:regex(x)}/{d:guid}"])
    assert known is not None
    assert {name for name, clears in known.items() if clears >= NUMBER} == {"a", "b", "d"}
