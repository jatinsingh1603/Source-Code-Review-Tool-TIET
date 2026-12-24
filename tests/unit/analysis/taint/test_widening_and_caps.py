"""Widened summaries, the cap on summaries, blocked calls and what a summary may hold (E17-03)."""

import json
from dataclasses import asdict

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.analysis.taint import interproc
from codekavach.analysis.taint.catalogue import Binding
from codekavach.analysis.taint.interproc import ProjectIndex, compute_summaries, make_lookup
from codekavach.analysis.taint.propagate import Budget, propagate_bound
from codekavach.analysis.taint.strings import callee_label, method_label
from codekavach.analysis.taint.summary import MAX_WIDENED_REACHES, FunctionSummary
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models import Language
from tests.support.perf import processor_seconds
from tests.support.taint import function_of, lower_source, shipped_catalogues

# The path is dropped on the way round the cycle, so no propagation carries a parameter of
# ``visit`` or ``descend`` to either sink: only widening can say that one may arrive.
CYCLE = (
    "import os\n"
    "import subprocess\n"
    "\n"
    "def visit(path, depth):\n"
    "    os.system(lookup_table(depth))\n"
    "    if depth:\n"
    "        return descend('fixed', depth)\n"
    "    return None\n"
    "\n"
    "def descend(name, depth):\n"
    "    subprocess.call(table.current, shell=True)\n"
    "    os.system('ls')\n"
    "    return visit('fixed', depth)\n"
    "\n"
    "def outside(value):\n"
    "    os.system(value)\n"
)


def _index(files: dict[str, str], language: Language = Language.PYTHON) -> ProjectIndex:
    index = ProjectIndex()
    for path, code in files.items():
        index.add(lower_source(code, language, path=path))
    return index


def _binding(index: ProjectIndex, path: str) -> Binding:
    module = index.modules[path]
    return Binding(shipped_catalogues(), module.aliases, module.language)


def _summaries(
    index: ProjectIndex, settings: TaintSettings | None = None, *, block: bool = False
) -> dict[str, FunctionSummary]:
    found = compute_summaries(
        index, lambda path: _binding(index, path), settings or TaintSettings(), block_unknown=block
    )
    return {qual: summary for (_, qual), summary in found.items()}


def _sinks(summary: FunctionSummary, param: int) -> set[int]:
    return {r.location.start_line for r in summary.param_to_sink if r.param == param}


# --- widening ---------------------------------------------------------------------------------


def test_a_widened_summary_reaches_every_sink_of_its_component() -> None:
    summaries = _summaries(_index({"m.py": CYCLE}), TaintSettings(recursion_iterations=1))
    for name in ("visit", "descend"):
        summary = summaries[name]
        assert (summary.degraded, summary.reason) == (True, "recursion bound reached")
        assert summary.param_to_return == {0, 1}
        for param in (0, 1):
            # line 12 passes a literal only, line 16 is not in the component
            assert _sinks(summary, param) == {5, 11}
        guessed = [r for r in summary.param_to_sink if r.param == 0]
        assert guessed and all(reach.uncertain for reach in guessed)
    assert not summaries["outside"].degraded


def test_a_caller_of_a_widened_function_gets_the_uncertain_flow() -> None:
    caller = "import m\nfrom flask import request\ndef view():\n    m.visit(request.args['q'], 3)\n"
    index = _index({"m.py": CYCLE, "v.py": caller})
    settings = TaintSettings(recursion_iterations=1)
    summaries = compute_summaries(index, lambda path: _binding(index, path), settings)
    flows = propagate_bound(
        function_of(index.modules["v.py"], "view"),
        _binding(index, "v.py"),
        budget=Budget.of(10),
        settings=settings,
        lookup=make_lookup(index, summaries, "v.py"),
    )
    assert {flow.sink_location.start_line for flow in flows} == {5, 11}
    assert all(flow.uncertain for flow in flows)


def test_a_settled_recursion_is_not_widened() -> None:
    summaries = _summaries(_index({"m.py": CYCLE}), TaintSettings(recursion_iterations=8))
    assert not summaries["visit"].degraded
    assert _sinks(summaries["visit"], 0) == set()


def test_a_function_whose_summary_fails_reaches_its_own_sinks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(*args: object, **kwargs: object) -> FunctionSummary:
        raise RuntimeError("boom")

    monkeypatch.setattr(interproc, "compute_summary", broken)
    outside = _summaries(_index({"m.py": CYCLE}))["outside"]
    assert outside.reason == "error"
    assert _sinks(outside, 0) == {16}


def test_a_method_widens_its_arguments_and_not_its_object() -> None:
    code = (
        "import os\n"
        "class Job:\n"
        "    def run(self, name, left):\n"
        "        os.system(pick(left))\n"
        "        return self.run('fixed', left)\n"
    )
    summary = _summaries(_index({"m.py": code}), TaintSettings(recursion_iterations=1))["Job.run"]
    assert summary.degraded
    assert {reach.param for reach in summary.param_to_sink} == {1, 2}


def test_the_relations_of_a_widened_summary_are_bounded() -> None:
    calls = "".join(f"    os.system(pick({n}, extra))\n" for n in range(MAX_WIDENED_REACHES))
    code = f"import os\ndef loop(a, b):\n{calls}    return loop('x', b)\n"
    summary = _summaries(_index({"m.py": code}), TaintSettings(recursion_iterations=1))["loop"]
    assert len(summary.param_to_sink) == MAX_WIDENED_REACHES


# --- the cap ----------------------------------------------------------------------------------


def test_the_cap_keeps_the_same_functions_every_time_and_leaves_a_cycle_out_whole() -> None:
    index = _index({"m.py": CYCLE, "z.py": "def one(x):\n    return x\n"})
    everything = _summaries(index)
    capped = _summaries(index, TaintSettings(max_summarised_functions=2))
    again = _summaries(index, TaintSettings(max_summarised_functions=2))
    assert len(capped) == 2 < len(everything)
    assert list(capped) == list(again)
    assert ("visit" in capped) == ("descend" in capped)
    assert "visit" not in _summaries(index, TaintSettings(max_summarised_functions=1))


# --- blocked calls ----------------------------------------------------------------------------


def test_a_summary_counts_the_calls_the_block_policy_made_clean() -> None:
    code = (
        "import vendor\n"
        "def f(value):\n"
        "    while value:\n"
        "        a = vendor.one(value)\n"
        "    b = vendor.two(value)\n"
        "    vendor.three('literal')\n"
        "    return a + b\n"
    )
    index = _index({"m.py": code})
    blocked = _summaries(index, block=True)["f"]
    assert (blocked.blocked_calls, blocked.param_to_return) == (2, frozenset())
    followed = _summaries(index)["f"]
    assert (followed.blocked_calls, followed.param_to_return) == (0, frozenset({0}))


# --- what a summary may hold ------------------------------------------------------------------

PLANTED = ("acme-secret", "ACME ledger", "acme note", "hunter")
LEAKY = {
    Language.PYTHON: (
        "import os\n"
        "import subprocess\n"
        "def f(value, other='acme-secret-default'):\n"
        "    # acme note: the ACME ledger\n"
        "    '''acme note in a docstring'''\n"
        "    a = connect('acme-secret.example.test').fetch(value)\n"
        "    b = ('ACME ledger: {}' + value).strip()\n"
        "    c = make('a.hunter2')(value)\n"
        "    d = (  # acme note\n"
        "        other).wrap(value)\n"
        "    os.system(a + 'acme-secret' + c)\n"
        "    subprocess.run(b + d, shell=True, cwd='acme-secret')\n"
        "    open_shell('acme-secret').cursor().execute(value + 'ACME ledger')\n"
        "    return f(a, 'acme-secret')\n"
    ),
    Language.JAVASCRIPT: (
        "const cp = require('child_process');\n"
        "function f(value) {\n"
        "  // acme note\n"
        "  const a = connect('acme-secret').fetch(value);\n"
        "  const b = table['acme-secret'](value) + `ACME ledger ${value}`;\n"
        "  const c = db /* acme note */ .wrap(value);\n"
        "  cp.exec(a + b + c + 'hunter2');\n"
        "  open('acme-secret').db.query(`ACME ledger ${a}`);\n"
        "  return f(a);\n"
        "}\n"
    ),
}


@pytest.mark.parametrize("language", [Language.PYTHON, Language.JAVASCRIPT])
@pytest.mark.parametrize("iterations", [1, 8])
def test_a_summary_holds_no_literal_and_no_comment(language: Language, iterations: int) -> None:
    index = _index({"m.src": LEAKY[language]}, language)
    summary = _summaries(index, TaintSettings(recursion_iterations=iterations))["f"]
    assert summary.degraded == (iterations == 1)
    assert summary.param_to_sink and summary.param_to_return
    text = json.dumps(asdict(summary), default=str)
    assert not [word for word in PLANTED if word in text]


@pytest.mark.parametrize(
    ("callee", "label", "method"),
    [
        ("os.path.join", "os.path.join", "join"),
        ("db.cursor().execute", "db.cursor().execute", "execute"),
        ("connect('acme.test').execute", "connect(...).execute", "execute"),
        ("rows['acme'][0].run", "rows[...][...].run", "run"),
        ("'acme {}'.format", "'...'.format", "format"),
        ("new Job('acme').run", "new Job(...).run", "run"),
        ("make('a.acme')", "make(...)", "make"),
        ("db /* acme */ .query", "db.query", "query"),
        ("connect('acme", "connect", "connect"),
        ("'acme'", "'...'", "function"),
        ('/acme"corp/.exec', "function", "function"),
        ("`${'`acme'}`.trim", "function", "function"),
        ("/a'b'/.exec", "exec", "exec"),
    ],
)
def test_callee_labels(callee: str, label: str, method: str) -> None:
    assert (callee_label(callee), method_label(callee)) == (label, method)


def test_a_label_of_a_hostile_callee_takes_linear_time() -> None:
    """Quadratic matching took over a minute on this text, which a scanned repository chooses."""
    started = processor_seconds()
    callee_label("'\\" * 30_000)
    assert processor_seconds() - started < 5


@given(st.text(alphabet="ab.()[]{}'\"`\\ \n#/*", max_size=40), st.sampled_from("'\"`"))
def test_a_label_never_shows_the_inside_of_a_string(around: str, quote: str) -> None:
    """Whatever follows it, a string literal at the head of a callee is not in its label."""
    text = f"open({quote}ZZplantedZZ{quote}).{around}"
    assert "planted" not in callee_label(text)
    assert "planted" not in method_label(text)
