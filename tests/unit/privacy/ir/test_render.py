"""The canonical L4 rendering and payload (E27-01)."""

import subprocess
import sys
import textwrap

import pytest

from codekavach.core.models import Language, PrivacyLevel
from codekavach.core.models.canonical import sha256_hex
from codekavach.privacy.ir.render import build_l4_payload, in_grammar, render_facts
from codekavach.privacy.ir.schema import AbstractionError, Fact, FactBundle, FactKind
from codekavach.privacy.ir.vocab import PositionFact
from codekavach.privacy.policy.decision import PolicyDecision
from tests.support.factories import make_candidate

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


def decision(level: PrivacyLevel = PrivacyLevel.L4, *, never_send: bool = False) -> PolicyDecision:
    return PolicyDecision(
        level=level, never_send=never_send, classifications=(), contributions=(), policy_hash="h"
    )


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


def test_the_l4_payload() -> None:
    candidate = make_candidate(cwe=(89,), taint_path=None)
    payload = build_l4_payload(BUNDLE, candidate, decision(), rule="python.sqli.cursor-execute")
    assert payload.level is PrivacyLevel.L4
    assert payload.slice_id is None
    assert payload.line_map == ()
    assert payload.payload_hash == sha256_hex(EXPECTED)
    assert payload.facts is not None
    assert payload.facts.sink_family == "sql_execute"
    assert payload.facts.strategy == "abstract_facts"


@pytest.mark.parametrize(
    "refused", [decision(PrivacyLevel.L3), decision(never_send=True)], ids=["l3", "never-send"]
)
def test_the_payload_is_refused_outside_l4(refused: PolicyDecision) -> None:
    with pytest.raises(AbstractionError):
        build_l4_payload(BUNDLE, make_candidate(cwe=(89,), taint_path=None), refused)
