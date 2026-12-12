"""The listed cases of the interprocedural engine (E17-03)."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codekavach.analysis.taint.catalogue import Binding
from codekavach.analysis.taint.frameworks import entry_seeds
from codekavach.analysis.taint.interproc import (
    ProjectIndex,
    compute_summaries,
    make_lookup,
    sccs,
)
from codekavach.analysis.taint.propagate import Budget, FlowWitness, propagate_bound
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models import Language
from tests.support.perf import assert_within_budget, measure
from tests.support.taint import function_of, lower_source, shipped_catalogues

SETTINGS = TaintSettings()


def _analyse(
    files: dict[str, str], path: str, function: str, config: TaintSettings = SETTINGS
) -> tuple[list[FlowWitness], dict[tuple[str, str], bool]]:
    index, bindings = ProjectIndex(), {}
    for name, code in files.items():
        module = lower_source(code, Language.PYTHON, path=name)
        index.add(module)
        bindings[name] = Binding(shipped_catalogues(), module.aliases, "python")
    block = config.unknown_callee == "block"
    summaries = compute_summaries(index, lambda p: bindings[p], config, block_unknown=block)
    target = function_of(index.modules[path], function)
    flows = propagate_bound(
        target,
        bindings[path],
        budget=Budget.of(10),
        settings=config,
        seeds=entry_seeds(target),
        lookup=make_lookup(index, summaries, path),
        block_unknown=block,
    )
    return flows, {key: value.degraded for key, value in summaries.items()}


def _sinks(code: str, function: str = "handler") -> list[int]:
    flows, _ = _analyse({"app.py": code}, "app.py", function)
    return sorted(cwe for flow in flows for cwe in flow.sink.weakness.cwe)


def test_components_come_callees_first_on_a_diamond_with_a_cycle() -> None:
    a, b, c, d, e = (("m.py", name) for name in "abcde")
    components = sccs({a: {b, c}, b: {d}, c: {d}, d: {e}, e: {d}})
    order = {key: position for position, group in enumerate(components) for key in group}
    assert order[d] == order[e]
    assert order[d] < order[b] < order[a]
    assert order[d] < order[c] < order[a]
    assert len(components) == 4


def test_a_mutually_recursive_pair_terminates_and_is_marked_degraded() -> None:
    code = (
        "import os\n"
        "def even(x, n):\n"
        "    if n:\n"
        "        return odd(x, n - 1)\n"
        "    os.system(x)\n"
        "    return x\n"
        "\n"
        "def odd(x, n):\n"
        "    return even(x + 'a', n)\n"
    )
    _, degraded = _analyse({"m.py": code}, "m.py", "even", TaintSettings(recursion_iterations=1))
    assert degraded[("m.py", "even")] and degraded[("m.py", "odd")]


@pytest.mark.parametrize(("policy", "found"), [("propagate", [78]), ("block", [])])
def test_an_unknown_callee_follows_the_policy_and_is_recorded(
    policy: str, found: list[int]
) -> None:
    code = (
        "import os\nfrom flask import request\nfrom vendor import shape\n\n"
        "def handler():\n    os.system(shape(request.args['q']))\n"
    )
    config = TaintSettings.model_validate({"unknown_callee": policy})
    flows, _ = _analyse({"app.py": code}, "app.py", "handler", config)
    assert sorted(cwe for flow in flows for cwe in flow.sink.weakness.cwe) == found
    assert all(flow.uncertain for flow in flows)  # the stage records this as a property


FLASK = (
    "import os\nfrom flask import Flask\napp = Flask(__name__)\n\n"
    "@app.route('/run/<name>')\ndef handler(name):\n    os.system('ls ' + name)\n"
)
FASTAPI = (
    "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n\n"
    "@app.get('/run/{name}')\ndef handler(name: str):\n    os.system('ls ' + name)\n"
)
DJANGO = (
    "import os\nfrom django.http import HttpResponse\n\n"
    "def handler(request):\n    os.system('ls ' + request.GET['name'])\n    return HttpResponse()\n"
)


@pytest.mark.parametrize("code", [FLASK, FASTAPI, DJANGO], ids=["flask", "fastapi", "django"])
def test_each_required_python_framework_seeds_its_request_data(code: str) -> None:
    assert _sinks(code) == [78]


def test_a_query_builders_raw_text_is_a_sink_and_its_parameters_are_not() -> None:
    head = (
        "from flask import request\nfrom sqlalchemy import text\n\n"
        "def handler(session):\n    name = request.args['name']\n"
    )
    bound = head + '    session.execute(text("SELECT * FROM t WHERE n = :n"), {"n": name})\n'  # noqa: S608 - the code under analysis
    raw = head + '    session.execute(text("SELECT * FROM t WHERE n = \'" + name + "\'"))\n'  # noqa: S608 - the code under analysis
    assert _sinks(bound) == []
    assert 89 in _sinks(raw)


def _chain(length: int) -> str:
    """``handler`` -> ``f1`` -> ... -> ``f<length>``, which runs the command."""
    body = "".join(f"def f{i}(x):\n    return f{i + 1}(x)\n\n" for i in range(1, length))
    return (
        "import os\nfrom flask import request\n\n"
        + body
        + f"def f{length}(x):\n    os.system(x)\n\n"
        + "def handler():\n    return f1(request.args['q'])\n"
    )


@given(st.integers(min_value=1, max_value=10))
@settings(max_examples=10, deadline=None)
def test_a_chain_is_followed_exactly_while_it_is_within_the_depth_bound(length: int) -> None:
    flows, _ = _analyse({"app.py": _chain(length)}, "app.py", "handler")
    assert bool(flows) == (length <= SETTINGS.max_depth)
    assert all(len(flow.steps) <= 3 * length + 3 for flow in flows)


def test_summarising_two_thousand_functions_stays_within_budget() -> None:
    files = {
        f"m{i}.py": "".join(f"def f{j}(x):\n    y = x + 'a'\n    return y\n\n" for j in range(50))
        for i in range(40)
    }
    index, bindings = ProjectIndex(), {}
    for name, code in files.items():
        module = lower_source(code, Language.PYTHON, path=name)
        index.add(module)
        bindings[name] = Binding(shipped_catalogues(), module.aliases, "python")
    assert_within_budget(
        measure(lambda: compute_summaries(index, lambda p: bindings[p], SETTINGS), repeat=1),
        20.0,
        label="summaries of 2000 functions",
    )
