"""A guard counts only for the routes it runs for: its place decides (E17)."""

from pathlib import Path

import pytest

from tests.support.authz_project import analyse, route, rules

FLASK = """
from flask import Flask, session, redirect
from flask_login import login_required
app = Flask(__name__)
"""
FASTAPI = """
from typing import Annotated
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException

def caller(x_token: str = Header()):
    if x_token != "a":
        raise HTTPException(status_code=401)
    return x_token
"""
EXPRESS = """
const express = require('express');
const app = express();
function gate(req, res, next) {
  if (!req.session.uid) return res.status(401).end();
  next();
}
"""


def protections(root: Path, files: dict[str, str]) -> dict[str, str]:
    access, _ = analyse(root, files)
    return {item.path: item.protection for item in access.endpoints}


def test_a_decorator_above_the_registration_guards_nothing(tmp_path: Path) -> None:
    """Flask keeps the function as it is when ``@app.post`` is reached: a well-known mistake."""
    code = f"""{FLASK}
@login_required
@app.post("/crates")
def crates():
    return "ok"

@app.post("/boxes")
@login_required
def boxes():
    return "ok"
"""
    access, candidates = analyse(tmp_path, {"app.py": code})
    assert route(access, "/crates").protection == "unguarded"
    assert route(access, "/boxes").protection == "guarded"
    assert rules(candidates) == [("unguarded_state_change", "app.py", 8)]
    assert "written above the line that registers the route" in candidates[0].message


def test_each_registration_of_one_function_has_the_decorators_below_it(tmp_path: Path) -> None:
    code = f"""{FLASK}
@app.route("/new", methods=["POST"])
@login_required
@app.route("/old", methods=["POST"])
def add():
    return "ok"
"""
    assert protections(tmp_path, {"app.py": code}) == {"/new": "guarded", "/old": "unguarded"}


def test_a_decorator_above_api_view_wraps_the_view_that_is_routed(tmp_path: Path) -> None:
    files = {
        "views.py": """
from django.contrib.auth.decorators import login_required
from rest_framework.decorators import api_view
@login_required
@api_view(["POST"])
def add(request):
    return None
""",
        "urls.py": """
from django.urls import path
import views
urlpatterns = [path("crates/", views.add)]
""",
    }
    assert protections(tmp_path, files) == {"/crates": "guarded"}


@pytest.mark.parametrize(
    "service",
    [
        "def service(who: str = Depends(caller)):\n    return Service(who)\n",
        "class service:\n    def __init__(self, who: str = Depends(caller)):\n"
        "        self.who = who\n",
        "def inner(who: Annotated[str, Depends(caller)]):\n    return who\n"
        "def service(who: str = Depends(inner)):\n    return Service(who)\n",
    ],
    ids=["function", "class", "two-levels"],
)
def test_the_dependencies_of_a_dependency_run_as_well(tmp_path: Path, service: str) -> None:
    code = f"""{FASTAPI}
app = FastAPI()
{service}
@app.post("/crates")
def crates(its = Depends(service)):
    return "ok"

@app.post("/boxes")
def boxes(its = Depends(paging)):
    return "ok"
"""
    assert protections(tmp_path, {"app.py": code}) == {"/crates": "guarded", "/boxes": "unguarded"}


@pytest.mark.parametrize(
    "written", ["its: Service = Depends()", "its: Annotated[Service, Depends()]"]
)
def test_depends_without_a_name_calls_the_declared_class(tmp_path: Path, written: str) -> None:
    code = f"""{FASTAPI}
app = FastAPI()
class Service:
    def __init__(self, who: str = Depends(caller)):
        self.who = who

@app.post("/crates")
def crates({written}):
    return "ok"
"""
    assert protections(tmp_path, {"app.py": code}) == {"/crates": "guarded"}


def test_a_mounted_application_does_not_have_the_dependencies_of_the_outer_one(
    tmp_path: Path,
) -> None:
    code = f"""{FASTAPI}
app = FastAPI(dependencies=[Depends(caller)])
other = FastAPI()
router = APIRouter()

@other.post("/crates")
def crates():
    return "ok"

@router.post("/boxes")
def boxes():
    return "ok"

app.mount("/v1", other)
app.include_router(router, prefix="/v2")
"""
    found = protections(tmp_path, {"app.py": code})
    assert found == {"/v1/crates": "unguarded", "/v2/boxes": "guarded"}


def test_a_mounted_application_has_the_middleware_of_the_outer_one(tmp_path: Path) -> None:
    code = f"""{FASTAPI}
from fastapi.responses import JSONResponse
app = FastAPI()
other = FastAPI()

@app.middleware("http")
async def every(request, call_next):
    if request.headers.get("authorization") is None:
        return JSONResponse({{}}, status_code=401)
    return await call_next(request)

@other.post("/crates")
def crates():
    return "ok"

app.mount("/v1", other)
"""
    assert protections(tmp_path, {"app.py": code}) == {"/v1/crates": "guarded"}


@pytest.mark.parametrize(
    ("outer", "inner"), [("middlewares=[auth]", ""), ("", "middlewares=[auth]")]
)
def test_a_sub_application_of_aiohttp_has_the_middleware_of_both(
    tmp_path: Path, outer: str, inner: str
) -> None:
    code = f"""
from aiohttp import web

@web.middleware
async def auth(request, handler):
    if request.headers.get("Authorization") is None:
        raise web.HTTPUnauthorized()
    return await handler(request)

async def add(request):
    return web.Response()

app = web.Application({outer})
other = web.Application({inner})
app.router.add_post("/boxes", add)
other.router.add_post("/crates", add)
app.add_subapp("/v1", other)
"""
    assert protections(tmp_path, {"app.py": code}) == {
        "/boxes": "guarded" if outer else "unguarded",
        "/v1/crates": "guarded",
    }


@pytest.mark.parametrize("prefix", ["/v1/*", "/v1/*rest", "/v1/{*rest}", "/v1/(.*)"])
def test_all_with_a_wildcard_guards_what_is_below_it(tmp_path: Path, prefix: str) -> None:
    code = f"""{EXPRESS}
app.all('{prefix}', gate);
app.post('/v1/crates', (req, res) => res.end());
app.post('/v2/crates', (req, res) => res.end());
"""
    found = protections(tmp_path, {"app.js": code})
    assert (found["/v1/crates"], found["/v2/crates"]) == ("guarded", "unguarded")


@pytest.mark.parametrize(
    "guard",
    [
        "if (!req.isAuthenticated()) { return res.redirect('/login'); } next();",
        "if (req.isAuthenticated()) { return next(); } res.redirect('/login');",
        "if (!req.user) { return next(new Error('who are you')); } next();",
    ],
)
def test_a_guard_that_asks_the_request_and_redirects_counts(tmp_path: Path, guard: str) -> None:
    code = f"""{EXPRESS}
app.post('/crates', (req, res, next) => {{ {guard} }}, (req, res) => res.end());
"""
    assert protections(tmp_path, {"app.js": code}) == {"/crates": "guarded"}


def test_a_check_of_the_form_is_no_guard(tmp_path: Path) -> None:
    code = f"""{EXPRESS}
const valid = (req, res, next) => {{
  if (req.body.password.length < 8) {{ return next(new Error('too short')); }}
  next();
}};
app.post('/crates', valid, (req, res) => res.end());
"""
    assert protections(tmp_path, {"app.js": code}) == {"/crates": "unguarded"}


@pytest.mark.parametrize("written", ["app.use('/admin/*', gate);", "app.all('/admin/*', gate);"])
def test_what_is_under_a_path_does_not_include_the_path(tmp_path: Path, written: str) -> None:
    """``/admin/*`` of Express does not match ``/admin``, the usual address of the first page."""
    code = f"""{EXPRESS}
{written}
app.post('/admin', (req, res) => res.end());
app.post('/admin/crates', (req, res) => res.end());
"""
    found = protections(tmp_path, {"app.js": code})
    assert found == {"/admin": "unguarded", "/admin/crates": "guarded"}


def test_all_in_front_of_the_same_path_is_a_guard_and_no_route(tmp_path: Path) -> None:
    code = f"""{EXPRESS}
app.route('/crates').all(gate).post((req, res) => res.end());
app.route('/boxes').post((req, res) => res.end()).all(gate);
app.all('/bags', gate);
app.post('/bags', (req, res) => res.end());
app.post('/bags/new', (req, res) => res.end());
app.all('/echo', (req, res) => res.end());
"""
    assert protections(tmp_path, {"app.js": code}) == {
        "/crates": "guarded",
        "/boxes": "unguarded",
        "/bags": "guarded",
        "/bags/new": "unguarded",
        "/echo": "unguarded",
    }


def test_a_parameter_callback_runs_for_the_routes_with_that_parameter(tmp_path: Path) -> None:
    """In any order, and not for the routes of a router that is mounted on the application."""
    code = f"""{EXPRESS}
const router = express.Router();
router.post('/bags/:id', (req, res) => res.end());
app.post('/crates', (req, res) => res.end());
app.post('/crates/:id', (req, res) => res.end());
app.param('id', gate);
app.use(router);
"""
    found = protections(tmp_path, {"app.js": code})
    assert found == {"/crates": "unguarded", "/crates/:id": "guarded", "/bags/:id": "unguarded"}


DJANGO_URLS = """
from django.urls import path
import views
urlpatterns = [path("crates/", views.Crates.as_view())]
"""


@pytest.mark.parametrize(
    ("classes", "expected"),
    [
        ("class Crates(LoginRequiredMixin, View):", "guarded"),
        ("class Crates(View, LoginRequiredMixin):", "unguarded"),
        ("class Own(LoginRequiredMixin):\n    pass\nclass Crates(View, Own):", "unguarded"),
        ("class Own(LoginRequiredMixin, View):\n    pass\nclass Crates(Own):", "guarded"),
        (
            "class One(View):\n    pass\nclass Two(LoginRequiredMixin, View):\n    pass\n"
            "class Crates(One, Two):",
            "guarded",  # Python asks One, Two, the mixin and only then View
        ),
        (
            "class Own(View):\n    def dispatch(self, request):\n"
            "        return View.dispatch(self, request)\n"
            "class Crates(Own, LoginRequiredMixin):",
            "unguarded",
        ),
    ],
    ids=["before", "after", "own-after", "inherited", "shared-view", "own-dispatch"],
)
def test_a_mixin_after_the_view_never_runs(tmp_path: Path, classes: str, expected: str) -> None:
    views = f"""
from django.contrib.auth.mixins import LoginRequiredMixin
from django.views import View
{classes}
    def post(self, request):
        return None
"""
    found = protections(tmp_path, {"views.py": views, "urls.py": DJANGO_URLS})
    assert found == {"/crates": expected}


@pytest.mark.parametrize(
    "dispatch",
    [
        "    @method_decorator(login_required)\n    def dispatch(self, *args, **kwargs):\n"
        "        return super().dispatch(*args, **kwargs)\n",
        "    def dispatch(self, request, *args, **kwargs):\n"
        "        if not request.user.is_authenticated:\n            raise PermissionDenied\n"
        "        return super().dispatch(request, *args, **kwargs)\n",
    ],
    ids=["decorated", "written-out"],
)
def test_the_dispatch_of_a_view_runs_before_its_methods(tmp_path: Path, dispatch: str) -> None:
    views = f"""
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.utils.decorators import method_decorator
from django.views import View
class Crates(View):
{dispatch}
    def post(self, request):
        return None
"""
    found = protections(tmp_path, {"views.py": views, "urls.py": DJANGO_URLS})
    assert found == {"/crates": "guarded"}


@pytest.mark.parametrize(
    ("wrapped", "expected"),
    [("", "unguarded"), ("require('fastify-plugin')", "guarded")],
    ids=["plugin", "fastify-plugin"],
)
def test_the_hooks_of_a_plugin_are_its_own(tmp_path: Path, wrapped: str, expected: str) -> None:
    """Fastify keeps the hooks of a plugin to its routes unless ``fastify-plugin`` wraps it."""
    files = {
        "app.js": """
const fastify = require('fastify')();
fastify.register(require('./auth'));
fastify.register(require('./crates'), { prefix: '/v1' });
""",
        "auth.js": f"""
{"const fp = " + wrapped + ";" if wrapped else ""}
async function auth(app) {{
  app.addHook('onRequest', async (request, reply) => {{
    if (!request.headers.authorization) return reply.code(401).send();
  }});
  app.post('/tokens', async (request, reply) => 1);
}}
module.exports = {"fp(auth)" if wrapped else "auth"};
""",
        "crates.js": """
module.exports = async function (app) { app.post('/crates', async (request, reply) => 1); };
""",
    }
    found = protections(tmp_path, files)
    assert found == {"/tokens": "guarded", "/v1/crates": expected}


def test_a_guard_that_decorates_the_application_of_fastify(tmp_path: Path) -> None:
    code = """
const fastify = require('fastify')();
fastify.decorate('authenticate', async (request, reply) => {
  try { await request.jwtVerify(); } catch (err) { reply.send(err); }
});
fastify.post('/crates', { onRequest: [fastify.authenticate] }, async (request, reply) => 1);
fastify.post('/boxes', async (request, reply) => 1);
"""
    found = protections(tmp_path, {"app.js": code})
    assert found == {"/crates": "guarded", "/boxes": "unguarded"}


def test_the_page_for_an_address_nobody_has_is_no_exception(tmp_path: Path) -> None:
    code = f"""{EXPRESS}
app.post('/a', gate, (req, res) => res.end());
app.post('/b', gate, (req, res) => res.end());
app.post('/c', gate, (req, res) => res.end());
app.get('*', (req, res) => res.status(404).end());
"""
    _, candidates = analyse(tmp_path, {"app.js": code})
    assert candidates == []


def test_a_middleware_of_nest_runs_for_the_routes_it_is_applied_to(tmp_path: Path) -> None:
    files = {
        "app.ts": """
import { Module, NestModule } from '@nestjs/common';
import { Door } from './door';
import { Bags } from './routes';
@Module({})
export class App implements NestModule {
  configure(consumer) {
    consumer.apply(Door).exclude('crates/open').forRoutes('crates', { path: 'boxes', method: 1 });
    consumer.apply(Door).forRoutes(Bags);
  }
}
""",
        "door.ts": """
import { Injectable, NestMiddleware, UnauthorizedException } from '@nestjs/common';
@Injectable()
export class Door implements NestMiddleware {
  use(req, res, next) {
    if (!req.headers.authorization) throw new UnauthorizedException();
    next();
  }
}
""",
        "routes.ts": """
import { Controller, Post } from '@nestjs/common';
@Controller('crates')
export class Crates { @Post() add() { return 1; } @Post('open') open() { return 1; } }
@Controller('boxes')
export class Boxes { @Post() add() { return 1; } }
@Controller('bags')
export class Bags { @Post() add() { return 1; } }
@Controller('tins')
export class Tins { @Post() add() { return 1; } }
""",
    }
    assert protections(tmp_path, files) == {
        "/crates": "guarded",
        "/crates/open": "unguarded",
        "/boxes": "guarded",
        "/bags": "guarded",
        "/tins": "unguarded",
    }


def test_a_pattern_as_the_path_of_a_middleware(tmp_path: Path) -> None:
    """A pattern that begins with a fixed text is a prefix; any other one counts for every route."""
    code = f"""{EXPRESS}
const api = express.Router();
app.use(/^\\/v1/, gate);
api.use(/(crates|boxes)$/, gate);
app.post('/v1/crates', (req, res) => res.end());
app.post('/v2/crates', (req, res) => res.end());
api.post('/bags', (req, res) => res.end());
app.use(api);
"""
    found = protections(tmp_path, {"app.js": code})
    assert found == {"/v1/crates": "guarded", "/v2/crates": "unguarded", "/bags": "guarded"}


def test_the_map_names_the_function_that_runs_before_every_request(tmp_path: Path) -> None:
    code = f"""{FLASK}
@app.before_request
def door():
    if "uid" not in session:
        return redirect("/login")

@app.post("/crates")
def crates():
    return "ok"
"""
    access, _ = analyse(tmp_path, {"app.py": code})
    assert [guard.name for guard in route(access, "/crates").guards] == ["door"]
