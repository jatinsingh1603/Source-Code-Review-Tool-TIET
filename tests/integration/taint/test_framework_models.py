"""Entry points of the supported frameworks, driven by the shipped catalogues (E17-03).

Each framework has flows that must be found and look-alikes that must stay clean.
"""

from pathlib import Path

import pytest
from structlog.testing import capture_logs

from codekavach.analysis.rules.pack import CatalogueEntry, CatalogueKind
from codekavach.analysis.taint.frameworks import compile_entry
from codekavach.core.models import Candidate
from tests.support.taint_project import PACK, found, scan

FASTAPI = "import os\nfrom fastapi import Depends, FastAPI, Request\napp = FastAPI()\n\n"
DJANGO = "import os\nfrom django.http import HttpResponse\n\n"
NEST = (
    "import { exec } from 'child_process';\n"
    "import { Body, Controller, Get, Param, ParseIntPipe, Query } from '@nestjs/common';\n\n"
)
KOA = "const Koa = require('koa');\n"
LOAD = "const { exec } = require('child_process');\nexports.load = (c) => exec('ls ' + c.%s);\n"


def nest(params: str, use: str, decorator: str = "@Get(':id')") -> dict[str, str]:
    body = f"  {decorator}\n  show({params}) {{\n    exec('ls ' + {use});\n  }}\n"
    return {"a.controller.ts": f"{NEST}@Controller('a')\nexport class A {{\n{body}}}\n"}


def fastapi(params: str, use: str, more: str = "") -> dict[str, str]:
    route = f'@app.get("/a/{{name}}")\ndef show({params}):\n    os.system("ls " + {use})\n'
    return {"main.py": FASTAPI + more + route}


def flask(route: str, params: str, use: str) -> dict[str, str]:
    head = "import os\nfrom flask import Flask\napp = Flask(__name__)\n\n"
    body = f'def show({params}):\n    os.system("ls " + {use})\n'
    return {"main.py": f'{head}@app.route("{route}")\n{body}'}


def django(route: str, params: str = "request, name", use: str = "name") -> dict[str, str]:
    return {
        "shop/views.py": f"{DJANGO}def show({params}):\n    os.system('ls ' + {use})\n",
        "shop/urls.py": (
            "from django.urls import path, re_path\nfrom . import views\n\n"
            f"urlpatterns = [{route}]\n"
        ),
    }


def view(base: str, method: str, use: str, imports: str) -> dict[str, str]:
    return {
        "views.py": (
            f"import os\n{imports}\n\nclass Show({base}):\n    def {method}:\n"
            f"        os.system('ls ' + {use})\n"
        )
    }


DRF = "from rest_framework.views import APIView"
VIEW = "from django.views import View"

FLOWS: dict[str, dict[str, str]] = {
    "django_path_keyword": django("path('a/<str:name>/', views.show)"),
    "django_regular_expression_group": django("re_path(r'^a/(?P<name>.+)$', views.show)"),
    "django_wrapped_view": {
        **django("path('a/<str:name>/', login_required(views.show))"),
    },
    "django_path_converter": django("path('a/<path:name>/', views.show)"),
    "django_class_view": view("View", "get(self, request, name)", "name", VIEW),
    "django_class_view_request": view(
        "View", "post(self, request)", "self.request.POST['q']", VIEW
    ),
    "django_view_through_a_project_base": {
        "base.py": f"{VIEW}\n\nclass Base(View):\n    pass\n",
        **view("Base", "get(self, request, name)", "name", "from base import Base"),
    },
    "rest_framework_data": view("APIView", "post(self, request)", "request.data['q']", DRF),
    "rest_framework_query": view("APIView", "get(self, request)", "request.query_params['q']", DRF),
    "rest_framework_function": {
        "views.py": (
            "import os\nfrom rest_framework.decorators import api_view\n\n@api_view(['GET'])\n"
            "def show(request, name):\n    os.system('ls ' + name)\n"
        )
    },
    "flask_text_parameter": flask("/a/<name>", "name", "name"),
    "flask_path_converter": flask("/a/<path:name>", "name", "name"),
    "flask_method_view": view(
        "MethodView", "get(self, name)", "name", "from flask.views import MethodView"
    ),
    "flask_registered_rule": {
        "main.py": (
            "import os\nfrom flask import Flask\napp = Flask(__name__)\n\ndef show(name):\n"
            "    os.system('ls ' + name)\n\napp.add_url_rule('/a/<name>', 'show', show)\n"
        )
    },
    "fastapi_text_parameter": fastapi("name: str", "name"),
    "fastapi_text_or_number": fastapi("name: int | str", "str(name)"),
    "fastapi_text_named_in_another_file": {
        **fastapi("name: Name", "name", "from deps import Name\n\n"),
        "deps.py": (
            "from typing import Annotated\nfrom fastapi import Query\n"
            "Name = Annotated[str, Query(max_length=5)]\n"
        ),
    },
    "fastapi_body_model": fastapi("item: Item", "item.name", "class Item:\n    pass\n\n"),
    "aiohttp_query": {
        "main.py": (
            "import os\nfrom aiohttp import web\n\nasync def show(request):\n"
            "    os.system('ls ' + request.query['q'])\n\n"
            "app = web.Application()\napp.router.add_get('/', show)\n"
        )
    },
    "aiohttp_body": {
        "main.py": (
            "import os\nfrom aiohttp import web\n\nasync def show(request):\n"
            "    data = await request.post()\n    os.system('ls ' + data['q'])\n\n"
            "app = web.Application()\napp.add_routes([web.post('/', show)])\n"
        )
    },
    "koa_context_passed_on": {
        "util.js": LOAD % "request.body.q",
        "main.js": (
            f"{KOA}const {{ load }} = require('./util');\nfunction run(ctx) {{ load(ctx); }}\n"
        ),
    },
    "koa_registered_handler": {
        "util.js": LOAD % "query.q",
        "main.js": (
            f"{KOA}const {{ load }} = require('./util');\n"
            "router.get('/a', async (context) => { load(context); });\n"
        ),
    },
    "express_handler_without_a_response": {
        "util.js": LOAD % "query.q",
        "main.js": (
            "const app = require('express')();\nconst { load } = require('./util');\n"
            "app.get('/a', (req) => load(req));\n"
        ),
    },
    "nest_param": nest("@Param('id') id: string", "id"),
    "nest_query": nest("@Query('q') q: string", "q"),
    "nest_body": nest("@Body() body: Item", "body.name"),
    "nest_annotation_that_nothing_enforces": nest("@Param('id') id: number", "id"),
    "celery_task": {
        "tasks.py": (
            "import os\nfrom celery import shared_task\n\n@shared_task\ndef show(name):\n"
            "    os.system('ls ' + name)\n"
        )
    },
    "typer_command": {
        "cli.py": (
            "import os\nimport typer\napp = typer.Typer()\n\n@app.command()\ndef show(name: str):\n"
            "    os.system('ls ' + name)\n"
        )
    },
}

CLEAN: dict[str, dict[str, str]] = {
    "django_integer_converter": django("path('a/<int:name>/', views.show)", use="str(name)"),
    "django_function_that_is_not_a_view": django("path('a/', views.other)"),
    "django_class_that_is_not_a_view": view(
        "Loader", "get(self, request, name)", "name", "from loaders import Loader"
    ),
    "rest_framework_other_object": view("APIView", "get(self, request)", "self.data['q']", DRF),
    "flask_integer_converter": flask("/a/<int:name>", "name", "str(name)"),
    "flask_parameter_the_route_does_not_name": flask("/a", "name='x'", "name"),
    "fastapi_dependency": fastapi("settings=Depends(get)", "settings.root", "def get(): ...\n\n"),
    "fastapi_annotated_dependency": {
        "main.py": (
            "import os\nfrom typing import Annotated\nfrom fastapi import Depends, FastAPI\n"
            "app = FastAPI()\n\n@app.get('/a')\n"
            "def show(settings: Annotated[Settings, Depends(get)]):\n"
            "    os.system('ls ' + settings.root)\n"
        )
    },
    "fastapi_dependency_named_in_the_file": fastapi(
        "settings: SettingsDep",
        "settings.root",
        "from typing import Annotated\nSettingsDep = Annotated[Settings, Depends(get)]\n\n",
    ),
    "fastapi_dependency_named_in_another_file": {
        **fastapi("db: SessionDep", "db.name", "from deps import SessionDep\n\n"),
        "deps/__init__.py": "from .database import SessionDep\n",
        "deps/database.py": (
            "from typing import Annotated\nfrom fastapi import Depends\n"
            "SessionDep = Annotated[Session, Depends(get_session)]\n"
        ),
    },
    "fastapi_session": fastapi("db: Session", "db.name"),
    "fastapi_background_tasks": fastapi("later: BackgroundTasks", "later.name"),
    "fastapi_integer": fastapi("name: int", "str(name)"),
    "fastapi_uuid": fastapi("name: UUID", "str(name)"),
    "fastapi_optional_flag": fastapi("name: bool | None = None", "str(name)"),
    "a_mock_is_not_a_route": {
        "helper.py": (
            "import os\nfrom unittest import mock\n\n@mock.patch('shop.views')\n"
            "def show(name):\n    os.system('ls ' + name)\n"
        )
    },
    "aiohttp_application_setting": {
        "main.py": (
            "import os\nfrom aiohttp import web\n\nasync def show(request):\n"
            "    os.system('ls ' + request.app['root'])\n\n"
            "app = web.Application()\napp.router.add_get('/', show)\n"
        )
    },
    "a_context_outside_koa": {
        "util.js": LOAD % "name",
        "main.js": "const { load } = require('./util');\nfunction draw(ctx) { load(ctx); }\n",
    },
    "a_cache_is_not_an_express_route": {
        "main.js": (
            "const { exec } = require('child_process');\n"
            "cache.get('key', (value) => exec('ls ' + value));\n"
        )
    },
    "nest_integer_pipe": nest("@Param('id', ParseIntPipe) id: number", "id"),
    "nest_undecorated_parameter": nest("id: string", "id"),
    "nest_decorator_of_another_library": {
        "a.ts": (
            "import { exec } from 'child_process';\nimport { Param } from './docs';\n"
            "class A {\n  show(@Param('id') id: string) { exec('ls ' + id); }\n}\n"
        )
    },
    "a_scheduled_job_receives_nothing_from_outside": {
        "jobs.py": (
            "import os\nfrom apscheduler.schedulers.blocking import BlockingScheduler\n"
            "sched = BlockingScheduler()\n\n@sched.scheduled_job('cron', hour=1)\n"
            "def nightly(name='x'):\n    os.system('ls ' + name)\n"
        )
    },
}


@pytest.mark.parametrize("name", sorted(FLOWS))
def test_outside_data_of_a_framework_is_followed(tmp_path: Path, name: str) -> None:
    rules = [rule for rule, _, _ in found(scan(tmp_path, FLOWS[name]))]
    assert len(rules) == 1, rules
    assert rules[0].endswith(".shell")


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_a_look_alike_of_a_framework_gives_no_flow(tmp_path: Path, name: str) -> None:
    assert found(scan(tmp_path, CLEAN[name])) == []


def first_note(candidate: Candidate) -> str:
    """The note of the first step; the line in it is that of the function, not its decorator."""
    assert candidate.taint_path is not None
    return candidate.taint_path.steps[0].note or ""


JOB = "import os\n\n{setup}\ndef nightly():\n    os.system('ls ' + os.environ['DIR'])\n{after}"


@pytest.mark.parametrize(
    ("files", "kind", "words"),
    [
        (flask("/a/<name>", "name", "name"), "http_handler", "from the route handler at line 6"),
        (FLOWS["celery_task"], "message_consumer", "from the message consumer at line 5"),
        (FLOWS["typer_command"], "cli_entry", "from the command-line entry point at line 6"),
        (
            {
                "jobs.py": JOB.format(
                    setup="from apscheduler.schedulers.blocking import BlockingScheduler\n",
                    after="\nBlockingScheduler().add_job(nightly, 'cron')\n",
                )
            },
            "scheduled_task",
            "from the scheduled task at line 5",
        ),
        (
            {
                "jobs.js": (
                    "const cron = require('node-cron');\n"
                    "const { exec } = require('child_process');\n"
                    "cron.schedule('* * * * *', () => {\n  exec('ls ' + process.env.DIR);\n});\n"
                )
            },
            "scheduled_task",
            "from the scheduled task at line 3",
        ),
        (
            {
                "main.js": (
                    "const { exec } = require('child_process');\n"
                    "const app = require('express')();\n"
                    "app.get('/a', (req, res) => {\n"
                    "  db.load((row) => {\n    exec('ls ' + req.query.q);\n  });\n});\n"
                )
            },
            "http_handler",
            "from the route handler at line 3",
        ),
    ],
)
def test_the_first_step_names_the_entry_point(
    tmp_path: Path, files: dict[str, str], kind: str, words: str
) -> None:
    (candidate,) = scan(tmp_path, files)
    assert words in first_note(candidate)
    assert dict(candidate.properties)["taint.entry_point"] == kind


def test_a_flow_outside_an_entry_point_names_none(tmp_path: Path) -> None:
    code = "import os\n\ndef helper():\n    os.system('ls ' + os.environ['DIR'])\n"
    (candidate,) = scan(tmp_path, {"a.py": code})
    assert "from the" not in first_note(candidate)
    assert "taint.entry_point" not in dict(candidate.properties)


def test_every_shipped_entry_point_is_understood() -> None:
    entries = [e for c in PACK.catalogues for e in c.items() if e.kind is CatalogueKind.ENTRY_POINT]
    taint = [e for e in entries if e.id.startswith(("python.", "javascript."))]
    assert taint
    assert [e.id for e in taint if compile_entry(e) is None] == []


def test_a_pattern_of_no_known_form_is_not_guessed() -> None:
    entry = CatalogueEntry(
        id="python.own.odd",
        kind=CatalogueKind.ENTRY_POINT,
        type="http_handler",
        pattern="with $X: ...",
    )
    with capture_logs():
        assert compile_entry(entry) is None
