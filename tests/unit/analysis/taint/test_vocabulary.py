"""Each language has its own words for what a method does (E17-01)."""

import pytest

from codekavach.analysis.taint.propagate import FlowWitness
from codekavach.analysis.taint.strings import READ_METHODS, STRING_METHODS
from codekavach.analysis.taint.vocabulary import DYNAMIC, JAVA, NUMBER, vocabulary_of
from codekavach.core.models import Language
from tests.support.taint import flows_of


def _flow(code: str, language: Language) -> FlowWitness:
    ((_, flow),) = flows_of(code, language)
    return flow


def test_python_and_javascript_keep_their_own_words() -> None:
    for language in (Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT):
        words = vocabulary_of(language.value)
        assert words is DYNAMIC
        assert dict(words.strings) == STRING_METHODS
        assert dict(words.reads) == READ_METHODS
        assert not words.carriers and not words.getters


@pytest.mark.parametrize("word", sorted(set(JAVA.reads) - set(READ_METHODS)))
def test_a_java_word_means_nothing_in_python(word: str) -> None:
    code = (
        "from flask import request\nimport os\ndef h(rows):\n"
        f"    os.system(rows.{word}(request.args['q']))\n"
    )
    assert _flow(code, Language.PYTHON).uncertain  # an unknown callee, as before


def test_a_java_getter_surely_returns_a_part_of_its_object() -> None:
    code = (
        "import jakarta.servlet.http.HttpServletRequest;\nclass C {\n"
        "  void h(HttpServletRequest r, Order o) throws Exception {\n"
        '    o.put(r.getParameter("q"));\n'
        "    Runtime.getRuntime().exec(o.%s);\n  }\n}\n"
    )
    assert not _flow(code % "getName()", Language.JAVA).uncertain
    assert _flow(code % "describe()", Language.JAVA).uncertain


def test_a_number_of_a_typed_language_is_harmless_in_a_path_too() -> None:
    assert {"sql", "path", "html"} <= NUMBER.clears
    code = (
        "import jakarta.servlet.http.HttpServletRequest;\nclass C {\n"
        "  void h(HttpServletRequest r) throws Exception {\n"
        '    %s n = Convert.to(r.getParameter("n"));\n'
        '    new java.io.FileReader("/srv/" + n);\n  }\n}\n'
    )
    assert flows_of(code % "int", Language.JAVA) == []
    assert len(flows_of(code % "String", Language.JAVA)) == 1


def test_a_measure_of_a_value_holds_none_of_its_text() -> None:
    code = (
        "class HomeController : Controller {{ void H() {{\n"
        '  var q = Request.Query["q"];\n  System.IO.File.Delete("/srv/" + rows.{}(q));\n}} }}\n'
    )
    assert flows_of(code.format("LastIndexOf"), Language.CSHARP) == []
    assert _flow(code.format("Describe"), Language.CSHARP).uncertain
