"""Identifier exhaustiveness and string/comment disjointness, over small generated programs.

The conformance corpus (``test_conformance.py``) is the acceptance criterion; this is the
"small generated programs" half of the same "Tests required" bullet. Hypothesis does not
generate arbitrary Python or JavaScript (nothing here parses it reliably); it instead picks and
orders a combination of small, independently valid statements from a fixed pool, so every
generated program is syntactically valid by construction while still varying shape, nesting and
which constructs appear together.
"""

from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.models import Language
from codekavach.parsing import parse
from tests.support.conformance import (
    assert_identifiers_exhaustive,
    assert_strings_and_comments_disjoint,
)
from tests.support.parsing_generators import (
    MORE_PROGRAMS,
    go_program,
    java_program,
    javascript_program,
    python_program,
)


@given(st.permutations(range(8)).map(lambda order: python_program(list(order))))
def test_python_identifiers_exhaustive_over_generated_programs(text: str) -> None:
    parsed = parse("generated.py", Language.PYTHON, text)
    assert_identifiers_exhaustive(Language.PYTHON, text, parsed)
    assert_strings_and_comments_disjoint(parsed)


@given(st.permutations(range(8)).map(lambda order: javascript_program(list(order))))
def test_javascript_identifiers_exhaustive_over_generated_programs(text: str) -> None:
    parsed = parse("generated.js", Language.JAVASCRIPT, text)
    assert_identifiers_exhaustive(Language.JAVASCRIPT, text, parsed)
    assert_strings_and_comments_disjoint(parsed)


@given(st.permutations(range(8)).map(lambda order: java_program(list(order))))
def test_java_identifiers_exhaustive_over_generated_programs(text: str) -> None:
    parsed = parse("Generated.java", Language.JAVA, text)
    assert parsed.error_count == 0
    assert_identifiers_exhaustive(Language.JAVA, text, parsed)
    assert_strings_and_comments_disjoint(parsed)


@given(st.permutations(range(8)).map(lambda order: go_program(list(order))))
def test_go_identifiers_exhaustive_over_generated_programs(text: str) -> None:
    parsed = parse("generated.go", Language.GO, text)
    assert parsed.error_count == 0
    assert_identifiers_exhaustive(Language.GO, text, parsed)
    assert_strings_and_comments_disjoint(parsed)


@given(data=st.data())
def test_identifiers_exhaustive_over_generated_programs_of_the_e07_05b_languages(
    data: st.DataObject,
) -> None:
    name = data.draw(st.sampled_from(sorted(MORE_PROGRAMS)))
    order = data.draw(st.permutations(range(8)))
    language = Language(name)
    text = MORE_PROGRAMS[name](list(order))
    parsed = parse(f"generated.{name}", language, text)
    assert parsed.error_count == 0, text
    assert_identifiers_exhaustive(language, text, parsed)
    assert_strings_and_comments_disjoint(parsed)
