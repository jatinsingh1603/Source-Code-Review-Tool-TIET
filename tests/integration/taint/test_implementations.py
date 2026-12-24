"""A call on an object of which only the interface, abstract class or base class is declared.

Each case runs the command in a subclass that the calling code never names. The flow must be found
and marked uncertain, because which subclass runs is decided when the program is put together. The
clean twins hold everything the finding depends on except one thing.
"""

from pathlib import Path

import pytest

from codekavach.analysis.taint.project import MAX_OVERRIDES
from codekavach.core.models import Candidate
from tests.support.taint_project import found, scan

HEAD = "import os\nfrom abc import ABC, abstractmethod\n\n"
BASE = "class Runner(ABC):\n    @abstractmethod\n    def run(self, value): ...\n\n"
SHELL = "class Shell(Runner):\n    def run(self, value):\n        os.system('ls ' + value)\n\n"
ROUTE = "from flask import request\nfrom base import Runner\n\ndef handler(r: Runner):\n"
CALL = "    r.run(request.args['q'])\n"
EXEC = "import { exec } from 'child_process';\n"
IMPL = "{ run(v: string) { exec('ls ' + v); } }\n"
NEST = (
    "import { Controller, Get, Query } from '@nestjs/common';\n%s\n"
    "@Controller('x')\nexport class XController {\n  constructor(private readonly svc: Svc) {}\n"
    "  @Get()\n  get(@Query('q') q: string) { this.svc.run(q); }\n}\n"
)

FLOWS: dict[str, tuple[dict[str, str], str]] = {
    "python_abstract_class": (
        {"base.py": HEAD + BASE, "impl.py": f"{HEAD}from base import Runner\n{SHELL}"},
        "impl.py",
    ),
    "python_two_levels_below": (
        {
            "base.py": HEAD + BASE,
            "mid.py": "from base import Runner\n\nclass Mid(Runner):\n    pass\n",
            "impl.py": f"{HEAD}from mid import Mid\n{SHELL}".replace("(Runner)", "(Mid)"),
        },
        "impl.py",
    ),
    "python_implementation_from_a_mixin": (
        {
            "base.py": HEAD + BASE,
            "mix.py": HEAD + SHELL.replace("Shell(Runner)", "Mixin"),
            "impl.py": (
                "from base import Runner\nfrom mix import Mixin\n\n"
                "class Shell(Mixin, Runner):\n    pass\n"
            ),
        },
        "mix.py",
    ),
    "python_protocol": (
        {
            "base.py": (
                "from typing import Protocol\n\nclass Runner(Protocol):\n"
                "    def run(self, value): ...\n"
            ),
            "impl.py": HEAD + SHELL.replace("(Runner)", ""),
        },
        "impl.py",
    ),
}


def uncertain(candidates: list[Candidate]) -> list[bool]:
    return [dict(c.properties).get("taint.uncertain") == "true" for c in candidates]


@pytest.mark.parametrize("name", sorted(FLOWS))
def test_a_python_call_reaches_the_implementation(tmp_path: Path, name: str) -> None:
    files, sink = FLOWS[name]
    candidates = scan(tmp_path, {"routes.py": ROUTE + CALL, **files})
    assert [(rule, path) for rule, path, _ in found(candidates)] == [
        ("taint.http_param.shell", sink)
    ]
    assert uncertain(candidates) == [True]


def test_a_template_method_reaches_the_step_a_subclass_fills_in(tmp_path: Path) -> None:
    files = {
        "base.py": (
            "class Job:\n    def go(self, value):\n        self.step(value)\n\n"
            "    def step(self, value):\n        raise NotImplementedError\n"
        ),
        "impl.py": (
            "import os\nfrom base import Job\n\nclass Shell(Job):\n    def step(self, value):\n"
            "        os.system(value)\n"
        ),
        "routes.py": (
            "from flask import request\nfrom base import Job\n\ndef handler(job: Job):\n"
            "    job.go(request.args['q'])\n"
        ),
    }
    candidates = scan(tmp_path, files)
    assert found(candidates) == [("taint.http_param.shell", "impl.py", 6)]
    assert uncertain(candidates) == [True]


@pytest.mark.parametrize(
    ("contract", "clause"),
    [
        ("export interface Svc { run(v: string): void; }\n", "implements Svc"),
        ("export interface Svc { run(v: string): void; }\n", "implements Other<string>, Svc"),
        ("export abstract class Svc { abstract run(v: string): void; }\n", "extends Svc"),
        ("export class Svc { run(v: string) { throw new Error('no'); } }\n", "extends Svc"),
    ],
)
def test_an_injected_typescript_service_reaches_its_implementation(
    tmp_path: Path, contract: str, clause: str
) -> None:
    files = {
        "svc.ts": contract,
        "impl.ts": f"import {{ Svc }} from './svc';\n{EXEC}export class Impl {clause} {IMPL}",
        "x.controller.ts": NEST % "import { Svc } from './svc';",
    }
    candidates = scan(tmp_path, files)
    assert found(candidates) == [("taint.http_param.shell", "impl.ts", 3)]
    assert uncertain(candidates) == [True]


def test_an_interface_that_extends_another_one(tmp_path: Path) -> None:
    files = {
        "svc.ts": "export interface Svc { run(v: string): void; }\n",
        "more.ts": (
            "import { Svc } from './svc';\nexport interface More extends Svc { x: string }\n"
        ),
        "impl.ts": (
            f"import {{ More }} from './more';\n{EXEC}export class Impl implements More {IMPL}"
        ),
        "x.controller.ts": NEST % "import { Svc } from './svc';",
    }
    assert found(scan(tmp_path, files)) == [("taint.http_param.shell", "impl.ts", 3)]


def test_a_value_returned_by_an_implementation_is_followed(tmp_path: Path) -> None:
    files = {
        "base.py": "class Names:\n    def clean(self, value):\n        return 'x'\n",
        "impl.py": (
            "from base import Names\n\nclass Same(Names):\n    def clean(self, value):\n"
            "        return value\n"
        ),
        "routes.py": (
            "import os\nfrom flask import request\nfrom base import Names\n\n"
            "def handler(names: Names):\n    os.system(names.clean(request.args['q']))\n"
        ),
    }
    candidates = scan(tmp_path, files)
    assert found(candidates) == [("taint.http_param.shell", "routes.py", 6)]
    assert uncertain(candidates) == [True]


def test_the_method_of_the_declared_class_stays_certain(tmp_path: Path) -> None:
    """A subclass that does the same does not make the flow in the class itself a guess."""
    base = HEAD + SHELL.replace("Shell(Runner)", "Runner")
    impl = (
        "from base import Runner\n\nclass Quiet(Runner):\n    def run(self, value):\n        pass\n"
    )
    candidates = scan(tmp_path, {"routes.py": ROUTE + CALL, "base.py": base, "impl.py": impl})
    assert len(candidates) == 1
    assert uncertain(candidates) == [False]


CLEAN: dict[str, dict[str, str]] = {
    "object_constructed_in_sight": {
        "routes.py": ROUTE.replace("r: Runner", "").replace("import Runner", "import Quiet")
        + "    r = Quiet()\n"
        + CALL,
        "base.py": (
            f"{HEAD}{BASE}class Quiet(Runner):\n    def run(self, value):\n        pass\n\n"
        ),
        "impl.py": f"{HEAD}from base import Quiet\n{SHELL}".replace("(Runner)", "(Quiet)"),
    },
    "declared_wider_than_it_is_constructed": {
        "routes.py": ROUTE.replace("r: Runner", "").replace("import Runner", "import Runner, Quiet")
        + "    r: Runner = Quiet()\n"
        + CALL,
        "base.py": f"{HEAD}{BASE}class Quiet(Runner):\n    def run(self, value):\n        pass\n\n",
        "impl.py": f"{HEAD}from base import Runner\n{SHELL}",
    },
    "class_of_another_hierarchy": {
        "routes.py": ROUTE + CALL,
        "base.py": HEAD + BASE,
        "impl.py": HEAD + SHELL.replace("(Runner)", ""),
    },
    "protocol_with_other_parameters": {
        "routes.py": ROUTE + CALL,
        "base.py": (
            "from typing import Protocol\n\nclass Runner(Protocol):\n"
            "    def run(self, value): ...\n"
        ),
        "impl.py": HEAD
        + SHELL.replace("(Runner)", "").replace("(self, value)", "(self, command, value)"),
    },
    "method_of_the_parent_through_super": {
        "routes.py": ROUTE.replace("Runner", "Child") + CALL,
        "base.py": (
            "class Top:\n    def run(self, value):\n        pass\n\n"
            "class Child(Top):\n    def run(self, value):\n        super().run(value)\n"
        ),
        "impl.py": (
            "import os\nfrom base import Top\n\nclass Other(Top):\n    def run(self, value):\n"
            "        os.system(value)\n"
        ),
    },
}


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_a_class_that_cannot_be_the_one_called_gives_no_flow(tmp_path: Path, name: str) -> None:
    assert found(scan(tmp_path, CLEAN[name])) == []


def test_with_more_implementations_than_are_followed_the_result_is_unknown(tmp_path: Path) -> None:
    """The call then counts as one of a function nobody described: what goes in may come out."""
    count = MAX_OVERRIDES + 8
    quiet = "".join(
        f"class C{n}(Runner):\n    def run(self, value):\n        return 'x'\n\n"
        for n in range(count)
    )
    body = "    os.system(r.run(request.args['q']))\n"
    files = {
        "routes.py": f"import os\n{ROUTE}{body}",
        "base.py": HEAD + BASE,
        "impl.py": f"from base import Runner\n\n{quiet}",
    }
    candidates = scan(tmp_path, files)
    assert [path for _, path, _ in found(candidates)] == ["routes.py"]
    assert uncertain(candidates) == [True]


def test_a_new_implementation_is_not_answered_from_the_cache(tmp_path: Path) -> None:
    state = tmp_path / "state"
    files = {"routes.py": ROUTE + CALL, "base.py": HEAD + BASE}
    assert scan(tmp_path / "project", files, state) == []
    files["impl.py"] = f"{HEAD}from base import Runner\n{SHELL}"
    assert len(scan(tmp_path / "project", files, state)) == 1
