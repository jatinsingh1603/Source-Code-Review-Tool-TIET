"""Flows through the ways Python and Node projects split code over files (E17-03).

Every case passes request data in one file to a command in another, through ``AnalyseTaintStage``,
and expects exactly one cross-file candidate at the command.
"""

import json
from pathlib import Path

import pytest

from codekavach.core.models import Candidate
from tests.support.taint_project import found, scan

HANDLER = "from flask import request\n"
RUN = "import os\n\ndef run(value):\n    os.system('ls ' + value)\n"
SERVICE = (
    "import os\n\nclass Service:\n    def run(self, value):\n        os.system('ls ' + value)\n"
)
STORED = (
    "import os\n\nclass Job:\n    def __init__(self, name, value):\n        self.name = name\n"
    "        self.value = value\n\n    def run(self):\n        os.system('ls ' + self.value)\n"
)


def handler(imports: str, body: str, signature: str = "def handler():") -> str:
    lines = "".join(f"    {line}\n" for line in body.split("\n"))
    return f"{HANDLER}{imports}\n\n{signature}\n{lines}"


PYTHON: dict[str, dict[str, str]] = {
    "object_made_by_a_class_method": {
        "routes.py": handler("from job import Job", "Job.of(request.args['q']).run()"),
        "job.py": (
            f"{STORED}\n    @classmethod\n    def of(cls, value) -> 'Job':\n"
            "        return cls('n', value)\n"
        ),
    },
    "called_object_in_a_variable": {
        "routes.py": handler("from svc import Service", "s = Service()\ns(request.args['q'])"),
        "svc.py": SERVICE.replace("def run", "def __call__"),
    },
    "constructor_that_takes_keyword_arguments": {
        "routes.py": handler("from job import Job", "Job(name='n', value=request.args['q']).run()"),
        "job.py": (
            "import os\n\nclass Job:\n    def __init__(self, **options):\n"
            "        self.value = options['value']\n\n    def run(self):\n"
            "        os.system('ls ' + self.value)\n"
        ),
    },
    "unpacked_arguments": {
        "routes.py": handler("from svc import run", "run(*[request.args['q']])"),
        "svc.py": RUN,
    },
    "method_that_returns_its_object": {
        "routes.py": handler("from job import Job", "Job().add(request.args['q']).run()"),
        "job.py": (
            "import os\n\nclass Job:\n    def add(self, value):\n        self.value = value\n"
            "        return self\n\n    def run(self):\n        os.system('ls ' + self.value)\n"
        ),
    },
    "factory_without_an_annotation": {
        "routes.py": handler("from svc import get", "get().run(request.args['q'])"),
        "svc.py": f"{SERVICE}\ndef get():\n    service = Service()\n    return service\n",
    },
    "lambda_with_a_name": {
        "routes.py": handler("from svc import run", "run(request.args['q'])"),
        "svc.py": "import os\n\nrun = lambda value: os.system('ls ' + value)\n",
    },
    "overloaded_function": {
        "routes.py": handler("from svc import run", "run(request.args['q'])"),
        "svc.py": f"from typing import overload\n{RUN}".replace(
            "def run(value)", "@overload\ndef run(value: str) -> None: ...\n\ndef run(value)"
        ),
    },
    "from_package_import_module": {
        "app/routes.py": handler("from . import svc", "svc.run(request.args['q'])"),
        "app/svc.py": RUN,
    },
    "parent_relative": {
        "app/api/routes.py": handler("from ..core.svc import run", "run(request.args['q'])"),
        "app/core/svc.py": RUN,
    },
    "re_exported_by_the_package": {
        "routes.py": handler("from core import run", "run(request.args['q'])"),
        "core/__init__.py": "from .svc import run\n",
        "core/svc.py": RUN,
    },
    "re_exported_under_another_name": {
        "routes.py": handler("import core", "core.launch(request.args['q'])"),
        "core/__init__.py": "from core.svc import run as launch\n",
        "core/svc.py": RUN,
    },
    "re_exported_by_a_wildcard": {
        "routes.py": handler("from core import run", "run(request.args['q'])"),
        "core/__init__.py": "from .svc import *\n",
        "core/svc.py": RUN,
    },
    "dotted_import": {
        "routes.py": handler("import core.svc", "core.svc.run(request.args['q'])"),
        "core/svc.py": RUN,
    },
    "inherited_method": {
        "app/routes.py": handler("from .child import Child", "Child().go(request.args['q'])"),
        "app/child.py": (
            "from .svc import Service\n\nclass Child(Service):\n    def go(self, value):\n"
            "        self.run(value)\n"
        ),
        "app/svc.py": SERVICE,
    },
    "inherited_method_through_super": {
        "app/routes.py": handler("from .child import Child", "Child().run(request.args['q'])"),
        "app/child.py": (
            "from .svc import Service\n\nclass Child(Service):\n    def run(self, value):\n"
            "        super().run(value)\n"
        ),
        "app/svc.py": SERVICE,
    },
    "annotated_parameter": {
        "app/routes.py": handler(
            "from .svc import Service", "svc.run(request.args['q'])", "def handler(svc: Service):"
        ),
        "app/svc.py": SERVICE,
    },
    "optional_string_annotation": {
        "app/routes.py": handler(
            "from app import svc",
            "job.run(request.args['q'])",
            "def handler(job: 'svc.Service | None' = None):",
        ),
        "app/__init__.py": "",
        "app/svc.py": SERVICE,
    },
    "module_level_instance": {
        "routes.py": handler("from core import service", "service.run(request.args['q'])"),
        "core.py": SERVICE + "\nservice = Service()\n",
    },
    "injected_field": {
        "routes.py": (
            "from flask import request\nfrom svc import Service\n\nclass Views:\n"
            "    def __init__(self, svc: Service):\n        self.svc = svc\n\n"
            "    def show(self):\n        self.svc.run(request.args['q'])\n"
        ),
        "svc.py": SERVICE,
    },
    "return_annotation": {
        "routes.py": handler("from svc import get", "svc = get()\nsvc.run(request.args['q'])"),
        "svc.py": SERVICE + "\ndef get() -> Service:\n    return Service()\n",
    },
    "constructor_state": {
        "routes.py": handler("from job import Job", "Job('x', request.args['q']).run()"),
        "job.py": STORED,
    },
    "constructor_state_by_keyword": {
        "routes.py": handler(
            "from job import Job", "job = Job(value=request.args['q'], name='x')\njob.run()"
        ),
        "job.py": STORED,
    },
    "constructor_state_through_super": {
        "routes.py": handler("from sub import Sub", "Sub(request.args['q']).run()"),
        "sub.py": (
            "from job import Job\n\nclass Sub(Job):\n    def __init__(self, value):\n"
            "        super().__init__('sub', value)\n"
        ),
        "job.py": STORED,
    },
    "state_read_by_a_helper_method": {
        "routes.py": handler("from job import Job", "Job(request.args['q']).run()"),
        "job.py": (
            "import os\n\nclass Job:\n"
            "    def __init__(self, value):\n        self.value = value\n\n"
            "    def run(self):\n        self.launch()\n\n"
            "    def launch(self):\n        os.system('ls ' + self.value)\n"
        ),
    },
    "class_method": {
        "routes.py": handler("from svc import Tool", "Tool.run(request.args['q'])"),
        "svc.py": (
            "import os\n\nclass Tool:\n    @classmethod\n    def run(cls, value):\n"
            "        os.system('ls ' + value)\n"
        ),
    },
}

EXEC = "const { exec } = require('child_process');\n"
ROUTE = "function handler(req, res) {\n  %s\n}\n"
CALL = "svc.run(req.query.q);"


def route(imports: str, body: str = CALL) -> str:
    return f"{imports}\n{ROUTE % body}"


REQUIRE = "const svc = require('./svc');"
ES_EXEC = "import { exec } from 'child_process';\n"
TS_SERVICE = ES_EXEC + "export class Svc {\n  run(x: string) { exec('ls ' + x); }\n}\n"

NODE: dict[str, dict[str, str]] = {
    "object_of_methods": {
        "routes.js": route(REQUIRE),
        "svc.js": EXEC + "module.exports = { run(x) { exec('ls ' + x); } };\n",
    },
    "object_of_functions": {
        "routes.js": route(REQUIRE),
        "svc.js": EXEC + "module.exports = { run: (x) => { exec('ls ' + x); } };\n",
    },
    "object_renaming_a_function": {
        "routes.js": route(REQUIRE),
        "svc.js": EXEC + "const go = (x) => { exec('ls ' + x); };\nmodule.exports = { run: go };\n",
    },
    "named_object": {
        "routes.js": route(REQUIRE),
        "svc.js": EXEC + "const api = { run(x) { exec('ls ' + x); } };\nmodule.exports = api;\n",
    },
    "exports_member_function": {
        "routes.js": route(REQUIRE),
        "svc.js": EXEC + "exports.run = function (x) { exec('ls ' + x); };\n",
    },
    "module_required_inside_an_object": {
        "routes.js": route("const api = require('./api');", "api.svc.run(req.query.q);"),
        "api/index.js": "module.exports = { svc: require('./svc') };\n",
        "api/svc.js": EXEC + "exports.run = (x) => { exec('ls ' + x); };\n",
    },
    "instance_inside_an_exported_object": {
        "routes.js": route("const api = require('./api');", "api.svc.run(req.query.q);"),
        "api.js": "const Svc = require('./svc');\nmodule.exports = { svc: new Svc() };\n",
        "svc.js": EXEC + "module.exports = class { run(x) { exec('ls ' + x); } };\n",
    },
    "method_named_in_brackets": {
        "routes.js": route("const svc = require('./svc');", "svc['run'](req.query.q);"),
        "svc.js": EXEC + "exports.run = (x) => { exec('ls ' + x); };\n",
    },
    "destructured_parameter": {
        "routes.js": route("const svc = require('./svc');", "svc.run({ a: 1, x: req.query.q });"),
        "svc.js": EXEC + "exports.run = ({ a, x }) => { exec('ls ' + x); };\n",
    },
    "parameter_after_a_pattern": {
        "routes.js": route("const svc = require('./svc');", "svc.run({ a: 1 }, req.query.q);"),
        "svc.js": EXEC + "exports.run = ({ a, b }, x) => { exec('ls ' + x); };\n",
    },
    "default_exported_instance": {
        "routes.ts": route("import svc from './svc';"),
        "svc.ts": TS_SERVICE + "export default new Svc();\n",
    },
    "typescript_export_assignment": {
        "routes.ts": route("import Svc = require('./svc');", "new Svc().run(req.query.q);"),
        "svc.ts": TS_SERVICE.replace("export class", "class") + "export = Svc;\n",
    },
    "static_factory": {
        "routes.js": route("const Svc = require('./svc');", "Svc.create().run(req.query.q);"),
        "svc.js": (
            EXEC + "class Svc { static create() { return new Svc(); }\n"
            "  run(x) { exec('ls ' + x); } }\nmodule.exports = Svc;\n"
        ),
    },
    "module_exports_member_arrow": {
        "routes.js": route("const { run } = require('./svc');", "run(req.query.q);"),
        "svc.js": EXEC + "module.exports.run = (x) => { exec('ls ' + x); };\n",
    },
    "module_exports_function": {
        "routes.js": route("const run = require('./svc');", "run(req.query.q);"),
        "svc.js": EXEC + "module.exports = function (x) { exec('ls ' + x); };\n",
    },
    "inline_require": {
        "routes.js": route("", "require('./svc').run(req.query.q);"),
        "svc.js": EXEC + "exports.run = (x) => { exec('ls ' + x); };\n",
    },
    "exported_class": {
        "routes.js": route("const Svc = require('./svc');", "new Svc().run(req.query.q);"),
        "svc.js": EXEC + "class Svc { run(x) { exec('ls ' + x); } }\nmodule.exports = Svc;\n",
    },
    "exported_instance": {
        "routes.js": route(REQUIRE),
        "svc.js": EXEC + "class Svc { run(x) { exec('ls ' + x); } }\nmodule.exports = new Svc();\n",
    },
    "exported_class_in_an_object": {
        "routes.js": route("const { Svc } = require('./svc');", "new Svc().run(req.query.q);"),
        "svc.js": EXEC + "class Svc { run(x) { exec('ls ' + x); } }\nmodule.exports = { Svc };\n",
    },
    "constructor_state": {
        "routes.js": route("const Job = require('./job');", "new Job(req.query.q).run();"),
        "job.js": (
            EXEC + "class Job {\n  constructor(x) { this.x = x; }\n"
            "  run() { exec('ls ' + this.x); }\n}\nmodule.exports = Job;\n"
        ),
    },
    "prototype_method": {
        "routes.js": route("const Job = require('./job');", "new Job(req.query.q).run();"),
        "job.js": (
            EXEC + "function Job(x) { this.x = x; }\n"
            "Job.prototype.run = function () { exec('ls ' + this.x); };\nmodule.exports = Job;\n"
        ),
    },
    "inherited_method": {
        "routes.js": route("const Child = require('./child');", "new Child().run(req.query.q);"),
        "child.js": "const Svc = require('./svc');\nmodule.exports = class extends Svc {};\n",
        "svc.js": EXEC + "module.exports = class Svc { run(x) { exec('ls ' + x); } };\n",
    },
    "default_exported_function": {
        "routes.mjs": route("import run from './svc.mjs';", "run(req.query.q);"),
        "svc.mjs": ES_EXEC + "export default function (x) { exec('ls ' + x); }\n",
    },
    "default_exported_class": {
        "routes.mjs": route("import Svc from './svc.mjs';", "new Svc().run(req.query.q);"),
        "svc.mjs": ES_EXEC + "export default class Svc { run(x) { exec('ls ' + x); } }\n",
    },
    "default_exported_name": {
        "routes.mjs": route("import go from './svc.mjs';", "go(req.query.q);"),
        "svc.mjs": ES_EXEC + "const run = (x) => { exec('ls ' + x); };\nexport default run;\n",
    },
    "exported_constant_arrow": {
        "routes.mjs": route("import { run } from './svc.mjs';", "run(req.query.q);"),
        "svc.mjs": ES_EXEC + "export const run = (x) => { exec('ls ' + x); };\n",
    },
    "export_list_with_alias": {
        "routes.mjs": route("import * as svc from './svc.mjs';"),
        "svc.mjs": ES_EXEC + "function go(x) { exec('ls ' + x); }\nexport { go as run };\n",
    },
    "barrel_file": {
        "routes.ts": route("import { run, other } from './lib';", "run(req.query.q);"),
        "lib/index.ts": "export * from './svc';\nexport { other } from './other';\n",
        "lib/svc.ts": ES_EXEC + "export function run(x: string) { exec('ls ' + x); }\n",
        "lib/other.ts": "export const other = 1;\n",
    },
    "typescript_injected_service": {
        "ctl.ts": (
            "import { Svc } from './svc';\nexport class Ctl {\n"
            "  constructor(private readonly svc: Svc) {}\n"
            "  show(req, res) { this.svc.run(req.query.q); }\n}\n"
        ),
        "svc.ts": TS_SERVICE,
    },
    "typescript_path_alias": {
        "tsconfig.json": json.dumps(
            {"compilerOptions": {"baseUrl": ".", "paths": {"@app/*": ["src/*"]}}}
        ),
        "src/routes.ts": route(
            "import { Svc } from '@app/core/svc';", "new Svc().run(req.query.q);"
        ),
        "src/core/svc.ts": TS_SERVICE,
    },
    "nested_configuration_extending_another": {
        "tsconfig.base.json": '{"compilerOptions": {"paths": {"~/*": ["./web/src/*"]}}} // base\n',
        "web/tsconfig.json": '{"extends": "../tsconfig.base.json"}',
        "web/src/api/routes.ts": route(
            "import { Svc } from '~/svc';", "new Svc().run(req.query.q);"
        ),
        "web/src/svc.ts": TS_SERVICE,
    },
    "package_imports_map": {
        "package.json": json.dumps({"imports": {"#lib/*": "./lib/*.js"}}),
        "web/routes.js": route("const svc = require('#lib/svc');"),
        "lib/svc.js": EXEC + "exports.run = (x) => { exec('ls ' + x); };\n",
    },
    "compiled_extension": {
        "routes.ts": route("import { Svc } from './svc.js';", "new Svc().run(req.query.q);"),
        "svc.ts": TS_SERVICE,
    },
    "jsx_file": {
        "routes.js": route(REQUIRE),
        "svc.jsx": EXEC + "exports.run = (x) => { exec('ls ' + x); };\n",
    },
    "mts_file": {
        "routes.ts": route("import { Svc } from './svc';", "new Svc().run(req.query.q);"),
        "svc.mts": TS_SERVICE,
    },
    "tsx_index": {
        "routes.ts": route("import { Svc } from './svc';", "new Svc().run(req.query.q);"),
        "svc/index.tsx": TS_SERVICE,
    },
}


def assert_one_cross_file(candidates: list[Candidate], sink: str) -> None:
    (candidate,) = candidates
    assert candidate.rule_id.endswith(".shell")
    assert candidate.primary_location.path == sink
    assert candidate.taint_path is not None and candidate.taint_path.is_cross_file
    assert dict(candidate.properties).get("taint.uncertain") is None


def sink_file(files: dict[str, str]) -> str:
    (path,) = (p for p, code in files.items() if "os.system(" in code or "exec(" in code)
    return path


@pytest.mark.parametrize("name", sorted(PYTHON))
def test_a_python_project_form_is_followed(tmp_path: Path, name: str) -> None:
    assert_one_cross_file(scan(tmp_path, PYTHON[name]), sink_file(PYTHON[name]))


@pytest.mark.parametrize("name", sorted(NODE))
def test_a_node_project_form_is_followed(tmp_path: Path, name: str) -> None:
    assert_one_cross_file(scan(tmp_path, NODE[name]), sink_file(NODE[name]))


CLEAN: dict[str, dict[str, str]] = {
    "module_whose_name_only_ends_the_same": {
        "routes.py": handler("from app.svc import run", "run(request.args['q'])"),
        "myapp/svc.py": RUN,
    },
    "installed_package_with_the_name_of_a_package_member": {
        "routes.py": handler("from svc import run", "run(request.args['q'])"),
        "app/__init__.py": "",
        "app/svc.py": RUN,
    },
    "attribute_that_was_not_tainted": {
        "routes.py": handler("from job import Job", "Job(request.args['q'], 'x').run()"),
        "job.py": STORED,
    },
    "attribute_stored_as_a_number": {
        "routes.py": handler("from job import Job", "Job(request.args['q']).run()"),
        "job.py": (
            "import os\n\nclass Job:\n    def __init__(self, value):\n"
            "        self.value = int(value)\n\n    def run(self):\n"
            "        os.system('ls %s' % self.value)\n"
        ),
    },
    "parameter_hiding_an_import": {
        "routes.py": handler("from svc import run", "run(request.args['q'])", "def handler(run):"),
        "svc.py": RUN,
    },
    "sibling_member_of_an_exported_object": {
        "routes.js": route("const svc = require('./svc');", "svc.safe(req.query.q);"),
        "svc.js": (
            EXEC + "module.exports = { run(x) { exec('ls ' + x); }, safe(x) { exec('ls'); } };\n"
        ),
    },
    "other_member_of_a_destructured_parameter": {
        "routes.js": route("const svc = require('./svc');", "svc.run({ y: req.query.q, x: 1 });"),
        "svc.js": EXEC + "exports.run = ({ x, y }) => { exec('ls ' + x); };\n",
    },
    "other_member_of_a_destructured_object": {
        "routes.js": route(
            "const svc = require('./svc');",
            "const o = { y: req.query.q };\n  const { x, y } = o;\n  svc.run(x);",
        ),
        "svc.js": EXEC + "exports.run = (x) => { exec('ls ' + x); };\n",
    },
    "accessor_that_quotes_what_it_returns": {
        "routes.py": handler("import os\nfrom svc import name", "os.system('ls ' + name())"),
        "svc.py": (
            "import shlex\nfrom flask import request\n\n"
            "def name():\n    return shlex.quote(request.args['q'])\n"
        ),
    },
    "alias_leaving_the_project": {
        "tsconfig.json": '{"compilerOptions": {"paths": {"@app/*": ["../../svc/*"]}}}',
        "routes.ts": route("import { Svc } from '@app/svc';", "new Svc().run(req.query.q);"),
        "svc.ts": TS_SERVICE,
    },
}


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_a_call_that_does_not_reach_the_command_gives_no_flow(tmp_path: Path, name: str) -> None:
    assert found(scan(tmp_path, CLEAN[name])) == []


def test_what_an_accessor_does_not_know_is_passed_on(tmp_path: Path) -> None:
    """A value that went through a call of another library is as uncertain as in one function."""
    files = {
        "routes.py": handler("import os\nfrom svc import name", "os.system('ls ' + name())"),
        "svc.py": (
            "import other\nfrom flask import request\n\n"
            "def name():\n    return other.lookup(request.args['q'])\n"
        ),
    }
    (candidate,) = scan(tmp_path, files)
    assert dict(candidate.properties)["taint.uncertain"] == "true"


def test_the_closest_module_of_the_same_name_wins(tmp_path: Path) -> None:
    files = {
        "one/routes.py": handler("from util import run", "run(request.args['q'])"),
        "one/util.py": "def run(value):\n    return None\n",
        "two/util.py": RUN,
    }
    assert found(scan(tmp_path, files)) == []


@pytest.mark.parametrize(("package", "count"), [("shop", 1), ("other", 0)])
def test_a_scan_of_the_package_folder_itself_resolves_its_name(
    tmp_path: Path, package: str, count: int
) -> None:
    files = {
        "__init__.py": "",
        "web/__init__.py": "",
        "web/routes.py": handler(f"from {package}.core import run", "run(request.args['q'])"),
        "core.py": RUN,
    }
    assert len(scan(tmp_path / "shop", files)) == count


def test_swapping_a_re_export_is_not_answered_from_the_cache(tmp_path: Path) -> None:
    files = {
        "routes.py": handler(
            "from core import first, second", "first(request.args['q'])\nsecond('x')"
        ),
        "core/__init__.py": "from .svc import run as first, safe as second\n",
        "core/svc.py": RUN + "\ndef safe(value):\n    return None\n",
    }
    state = tmp_path / "state"
    assert len(scan(tmp_path / "project", files, state)) == 1
    files["core/__init__.py"] = "from .svc import run as second, safe as first\n"
    assert scan(tmp_path / "project", files, state) == []


def test_a_cycle_of_re_exports_ends(tmp_path: Path) -> None:
    files = {
        "routes.py": handler("from a import run", "run(request.args['q'])"),
        "a.py": "from b import run\nfrom b import *\n",
        "b.py": "from a import run\nfrom a import *\n",
        "x.js": "export * from './y';\nexport { run } from './y';\n",
        "y.js": "export * from './x';\nexport { run } from './x';\n",
        "z.js": route("import { run } from './x';", "run(req.query.q);"),
        "loop.py": "class A(B):\n    pass\n\nclass B(A):\n    pass\n\ndef f(a: A):\n    a.go(1)\n",
    }
    assert found(scan(tmp_path, files)) == []


def test_an_object_that_cannot_be_called_does_not_lose_the_other_flows(tmp_path: Path) -> None:
    files = {
        "routes.py": handler("from core import run", "run(request.args['q'])"),
        "core.py": RUN,
        "odd.py": (
            "class Box:\n    @classmethod\n    def of(cls, v):\n        made = cls(v)\n"
            "        return made()\n\n    def use(self):\n        return self()\n"
        ),
    }
    assert found(scan(tmp_path, files)) == [("taint.http_param.shell", "core.py", 4)]


def test_very_long_chains_are_given_up_not_failed(tmp_path: Path) -> None:
    """A name re-exported by hundreds of files, and classes that each hold the next one."""
    files = {"routes.py": handler("from m0 import run", "run(request.args['q'])")}
    for number in range(400):
        files[f"m{number}.py"] = f"from m{number + 1} import run\n"
        files[f"c{number}.py"] = (
            f"from c{number + 1} import C{number + 1}\n\nclass C{number}:\n"
            f"    def __init__(self):\n        self.next = C{number + 1}()\n\n"
            "    def go(self, v):\n        self.next.next.next.go(v)\n"
        )
    assert found(scan(tmp_path, files)) == []
