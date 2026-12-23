"""Flows into callbacks and inner functions, which use variables of the outer function (E17-03).

Every case takes request data in one function and runs a command in a function written inside it.
"""

from pathlib import Path

import pytest

from tests.support.taint_project import found, scan

EXEC = "const { exec } = require('child_process');\n"
FLASK = "import os, shlex\nfrom flask import request\n\n"
SHELL = "taint.http_param.shell"


def node(body: str, head: str = EXEC) -> dict[str, str]:
    return {"main.js": f"{head}function show(req, res) {{\n  {body}\n}}\n"}


def python(body: str) -> dict[str, str]:
    lines = "".join(f"    {line}\n" for line in body.split("\n"))
    return {"main.py": f"{FLASK}def show():\n    q = request.args['q']\n{lines}"}


FLOWS: dict[str, dict[str, str]] = {
    "callback": node("const q = req.query.q;\n  db.connect(() => { exec('ls ' + q); });"),
    "promise": node("const { q } = req.query;\n  load().then((x) => exec('ls ' + q));"),
    "nested_callbacks": node(
        "const q = req.query.q;\n  a(() => { b(() => { c(() => { exec('ls ' + q); }); }); });"
    ),
    "function_called_at_once": node("const q = req.query.q;\n  (async () => { exec(q); })();"),
    "hoisted_function": node(
        "function run() { exec('ls ' + q); }\n  const q = req.query.q;\n  run();"
    ),
    "request_used_directly": node("load(() => { exec('ls ' + req.query.q); });"),
    "request_under_another_name": {
        "main.js": (
            f"{EXEC}const router = require('express').Router();\n"
            "router.get('/a', (request, res) => {\n"
            "  load(() => { exec('ls ' + request.query.q); });\n});\n"
        )
    },
    "parameter_of_a_service": {
        "main.js": (
            "const svc = require('./svc');\nfunction show(req, res) { svc.run(req.query.q); }\n"
        ),
        "svc.js": f"{EXEC}exports.run = (x) => new Promise((ok) => {{ exec('ls ' + x, ok); }});\n",
    },
    "python_function": python("def run():\n    os.system('ls ' + q)\nrun()"),
    "python_decorated_function": python(
        "@retry\ndef run(n):\n    os.system('ls ' + q)\npool.map(run, [1])"
    ),
    "python_second_lambda": python("a = go(lambda: 1)\npool.submit(lambda: os.system(q))"),
    "python_returned_function": {
        "main.py": (
            "from flask import request\nfrom svc import make\n\n"
            "def show():\n    make(request.args['q'])()\n"
        ),
        "svc.py": (
            "import os\n\ndef make(value):\n    def run():\n        os.system('ls ' + value)\n"
            "    return run\n"
        ),
    },
    "inline_require": node("require('child_process').exec('ls ' + req.query.q);", ""),
    "required_member": node(
        "exec('ls ' + req.query.q);", "const exec = require('child_process').exec;\n"
    ),
    "renamed_member": node(
        "run('ls ' + req.query.q);",
        "const cp = require('child_process');\nconst run = cp.exec;\n",
    ),
    "promisified_member": node(
        "await run('ls ' + req.query.q);",
        "const util = require('util');\n"
        "const run = util.promisify(require('node:child_process').exec);\n",
    ),
}

CLEAN: dict[str, dict[str, str]] = {
    "parameter_of_the_same_name": node("const q = req.query.q;\n  load((q) => { exec(q); });"),
    "variable_of_the_same_name": node(
        "const q = req.query.q;\n  load(() => { const q = 'x'; exec('ls ' + q); });"
    ),
    "number": node("const q = Number(req.query.q);\n  load(() => { exec('ls ' + q); });"),
    "member_the_server_fills": node("load(() => { exec('ls ' + req.app.root); });"),
    "python_quoted_value": python(
        "safe = shlex.quote(q)\ndef run():\n    os.system('ls ' + safe)\nrun()"
    ),
    "python_attribute_of_the_same_name": python("def run(o):\n    os.system('ls ' + o.q)\nrun(1)"),
}


@pytest.mark.parametrize("name", sorted(FLOWS))
def test_a_value_used_by_an_inner_function_is_followed_once(tmp_path: Path, name: str) -> None:
    assert [rule for rule, _, _ in found(scan(tmp_path, FLOWS[name]))] == [SHELL]


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_an_inner_function_that_uses_no_outside_data_is_clean(tmp_path: Path, name: str) -> None:
    assert found(scan(tmp_path, CLEAN[name])) == []


def test_the_path_says_where_the_value_enters_the_inner_function(tmp_path: Path) -> None:
    (candidate,) = scan(tmp_path, FLOWS["python_function"])
    assert candidate.taint_path is not None
    notes = [step.note for step in candidate.taint_path.steps]
    assert "used in inner function run" in notes


def test_deeply_nested_functions_do_not_fail_the_file(tmp_path: Path) -> None:
    body = "const q = req.query.q;\n  " + "a(() => {" * 150 + "exec(q);" + "});" * 150
    files = {**node(body), "other.js": f"{EXEC}function f(req, res) {{ exec(req.query.q); }}\n"}
    assert (SHELL, "other.js", 2) in found(scan(tmp_path, files))
