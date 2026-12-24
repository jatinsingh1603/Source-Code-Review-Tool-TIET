"""Reading route texts and annotations for the parameters they narrow (E17-03)."""

import pytest

from codekavach.analysis.taint.frameworks import EntryPoint, _route_parameters
from codekavach.analysis.taint.interproc import ProjectIndex
from codekavach.core.models import Language
from tests.support.perf import processor_seconds
from tests.support.taint import entry_point, lower_source

NUMBER = {"sql", "shell", "nosql"}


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
        "b": set(),
        "c": set(),
        "d": NUMBER,
        "e": set(),
    }


def test_a_parameter_is_only_as_narrow_as_its_widest_route() -> None:
    assert _route_parameters(["/a/<int:x>", "/b/<path:x>"]) == {"x": frozenset()}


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
