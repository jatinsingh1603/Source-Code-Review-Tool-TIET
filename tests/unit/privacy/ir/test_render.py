"""The canonical L4 rendering and payload (E27-01)."""

import subprocess
import sys
import textwrap

import pytest

from codekavach.core.models import Language
from codekavach.privacy.ir.render import in_grammar, render_facts
from codekavach.privacy.ir.schema import Fact, FactBundle, FactKind
from codekavach.privacy.ir.vocab import PositionFact

BUNDLE = FactBundle(
    cwe=(89,),
    language=Language.PYTHON,
    facts=(
        Fact(id="f1", kind=FactKind.SOURCE, value="http_param", attributes=(("param_index", 0),)),
        Fact(id="f2", kind=FactKind.SINK, value="sql_execute", api="sqlite3.connect"),
        Fact(id="f3", kind=FactKind.SANITISER, value="none"),
        Fact(
            id="f4",
            kind=FactKind.PATH,
            attributes=(("concat_count", 2), ("distinct_sinks", 1), ("path_length", 3)),
        ),
        Fact(
            id="f5",
            kind=FactKind.GUARD,
            value="authentication_check",
            position=PositionFact.AFTER_SOURCE,
        ),
    ),
)
EXPECTED = """\
# codekavach abstract facts v1
candidate: cwe-89 language=python
f1 source http_param param_index=0
f2 sink sql_execute api=sqlite3.connect
f3 sanitiser none
f4 path path_length=3 concat_count=2 distinct_sinks=1
f5 guard authentication_check position=after_source
"""


def test_the_canonical_text() -> None:
    assert render_facts(BUNDLE) == EXPECTED


def test_rendering_is_byte_identical_in_another_process() -> None:
    script = textwrap.dedent(
        f"""
        import sys
        sys.path.insert(0, {str(__import__("pathlib").Path.cwd())!r})
        from tests.unit.privacy.ir.test_render import BUNDLE
        from codekavach.privacy.ir.render import render_facts
        sys.stdout.write(render_facts(BUNDLE))
        """
    )
    out = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    ).stdout
    assert out == render_facts(BUNDLE)


@pytest.mark.parametrize(
    "line",
    [
        "f1 source premium_accounts",
        "f1 sink sql_execute api=x y",
        "candidate: cwe-89 language=python owner=alice",
        "f1 path path_length=100",
        "# a comment",
        "f1 guard null_check position=inside",
        "f1 path concat_count=2 path_length=3",
        "f1 sink sql_execute sql_select",
        "f1  sink",
        "f1 sink clamped=yes clamped=yes",
    ],
)
def test_the_grammar_refuses_free_text(line: str) -> None:
    assert not in_grammar(line)


def test_every_rendered_line_matches_the_grammar() -> None:
    assert all(in_grammar(line) for line in render_facts(BUNDLE).splitlines())
