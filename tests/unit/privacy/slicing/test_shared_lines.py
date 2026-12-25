"""A line that holds more than one thing is cut like any other: a comment, two statements, a page.

``run(x)  # why`` outside a function has no single node around the line but the file itself, so no
strategy found a statement there and the finding was never sent at L3 and L4.
"""

import pytest

from codekavach.core.models import Language
from codekavach.parsing import parse
from codekavach.privacy.slicing.assemble import file_text
from codekavach.privacy.slicing.budget import SliceBudget
from codekavach.privacy.slicing.select import StrategySelector
from codekavach.privacy.slicing.strategies.enclosing import EnclosingFunctionStrategy
from codekavach.privacy.slicing.strategies.window import SinkWindowStrategy
from tests.support.factories import make_location
from tests.support.slicing import candidate_at, make_index

BUDGET = SliceBudget(2048)
STRATEGIES: dict[str, StrategySelector | EnclosingFunctionStrategy | SinkWindowStrategy] = {
    "selector": StrategySelector(),
    "enclosing": EnclosingFunctionStrategy(),
    "window": SinkWindowStrategy(),
}
# name: (language, file, code, line of the finding, a text the slice must have)
LINES = {
    "python-comment": (Language.PYTHON, "a.py", "import os\n\nos.system(b)  # run\n", 3, "(b)"),
    "python-two": (Language.PYTHON, "a.py", "import os\n\nb = 1; os.system(b)\n", 3, "(b)"),
    "python-two-long": (
        Language.PYTHON,
        "a.py",
        "import os\n\na = [\n    1\n]; os.system(\n    b\n)  # run\nc = 2\n",
        5,
        "os.system(\n    b\n)",
    ),
    "python-statements": (Language.PYTHON, "a.py", "a = 1\nb = 2\nc = 3\n", 1, "a = 1"),
    "javascript-comment": (
        Language.JAVASCRIPT,
        "a.js",
        "const b = 1;\neval(b); // run\n",
        2,
        "(b)",
    ),
    "javascript-one-line": (Language.JAVASCRIPT, "a.js", "var b = 1; eval(b); f();\n", 1, "(b)"),
    "typescript-comment": (
        Language.TYPESCRIPT,
        "a.ts",
        "let b: any;\neval(b); /* run */\n",
        2,
        "(b)",
    ),
    "php-comment": (Language.PHP, "a.php", "<?php\nsystem($b); // run\n", 2, "($b)"),
    "php-two": (Language.PHP, "a.php", "<?php\necho 1; echo $b;\n", 2, "echo $b"),
    "php-short-echo": (
        Language.PHP,
        "a.php",
        "<?php $a = 1; ?>\n<ul>\n<li><?= $b ?></li>\n</ul>\n",
        3,
        "<?= $b ?>",
    ),
    "php-page": (
        Language.PHP,
        "a.php",
        "<?php $a = 1; ?>\n<ul>\n<li><?php echo $b; ?></li>\n</ul>\n",
        3,
        "echo $b;",
    ),
    "ruby-comment": (Language.RUBY, "a.rb", "b = 1\neval(b) # run\n", 2, "(b)"),
    "ruby-two": (Language.RUBY, "a.rb", "b = 1; eval(b)\n", 1, "(b)"),
    "kotlin-comment": (Language.KOTLIN, "a.kt", "import a.b\n\nval c = f(b) // run\n", 3, "(b)"),
    "java-comment": (
        Language.JAVA,
        "A.java",
        'class A {\n  static String b = f("a"); // run\n  int c;\n}\n',
        2,
        "f(",
    ),
    "csharp-comment": (
        Language.CSHARP,
        "a.cs",
        "class A {\n  static string b = F(1); // run\n  int c;\n}\n",
        2,
        "F(1)",
    ),
    "go-comment": (Language.GO, "a.go", "package a\n\nvar c = f(b) // run\n", 3, "f(b)"),
    "c-comment": (Language.C, "a.c", "char b[1]; /* run */\nint c;\n", 1, "b[1]"),
    "cpp-comment": (Language.CPP, "a.cpp", "char b[1]; // run\nint c;\n", 1, "b[1]"),
}


@pytest.mark.parametrize("strategy", sorted(STRATEGIES))
@pytest.mark.parametrize("name", sorted(LINES))
def test_a_line_with_more_than_one_thing_is_cut(name: str, strategy: str) -> None:
    language, path, source, line, wanted = LINES[name]
    index = make_index({path: source})
    slice_ = STRATEGIES[strategy].build(candidate_at(path, line), index, budget=BUDGET)
    assert any(segment.region.contains_line(line) for segment in slice_.segments)
    text = file_text(slice_.segments, language)
    assert wanted in text
    assert parse("slice", language, text).error_count == 0


def test_every_language_has_a_case() -> None:
    from codekavach.privacy.slicing.languages import SHAPES  # noqa: PLC0415

    assert {language for language, *_ in LINES.values()} == set(SHAPES)


def test_a_finding_over_several_statements_gets_all_of_them() -> None:
    index = make_index({"a.py": "a = 1  # one\nb = 2\nc = 3\nd = 4\n"})
    where = make_location(
        path="a.py", start_line=1, end_line=3, start_col=None, end_col=None, symbol=None
    )
    candidate = candidate_at("a.py", 1).evolve(locations=(where,))
    slice_ = EnclosingFunctionStrategy().build(candidate, index, budget=BUDGET)
    assert "a = 1  # one\nb = 2\nc = 3" in file_text(slice_.segments, Language.PYTHON)


@pytest.mark.parametrize("line", ["import os  # the system", "import os; import sys"])
def test_an_import_that_shares_its_line_is_taken(line: str) -> None:
    index = make_index({"a.py": f"{line}\n\n\ndef f(a):\n    os.system(a)\n"})
    slice_ = EnclosingFunctionStrategy().build(candidate_at("a.py", 5), index, budget=BUDGET)
    assert line in file_text(slice_.segments, Language.PYTHON)


def test_a_field_with_a_comment_does_not_take_its_class() -> None:
    fields = "".join(f"  int f{number}; // {number}\n" for number in range(200))
    index = make_index({"A.java": f"class A {{\n{fields}}}\n"})
    slice_ = EnclosingFunctionStrategy().build(candidate_at("A.java", 3), index, budget=BUDGET)
    text = file_text(slice_.segments, Language.JAVA)
    assert "int f1;" in text
    assert "int f150;" not in text
