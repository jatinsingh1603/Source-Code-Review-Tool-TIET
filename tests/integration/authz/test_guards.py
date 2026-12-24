"""Every way a framework lets a guard be written, each beside its vulnerable twin."""

from pathlib import Path

import pytest

from tests.support.authz_project import analyse, route, rules

FLASK_HEAD = """
from functools import wraps
from flask import Flask, Blueprint, abort, g, request, jsonify, session

app = Flask(__name__)

def signed_in(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return view(*args, **kwargs)
    return inner

def logged(view):
    @wraps(view)
    def inner(*args, **kwargs):
        print("called")
        return view(*args, **kwargs)
    return inner
"""
FASTAPI_HEAD = """
from fastapi import FastAPI, APIRouter, Depends, Header, HTTPException

app = FastAPI()

def caller(x_token: str = Header()):
    if x_token != "a":
        raise HTTPException(status_code=401)
    return x_token

def paging(limit: int = 10):
    if limit > 100:
        raise HTTPException(status_code=422)
    return limit
"""
EXPRESS_HEAD = """
const express = require('express');
const app = express();
const router = express.Router();
function gate(req, res, next) {
  if (!req.session.uid) return res.status(401).end();
  next();
}
function trace(req, res, next) { console.log(req.path); next(); }
"""

GUARDED: list[tuple[str, dict[str, str], str]] = [
    (
        "flask-decorator",
        {
            "app.py": FLASK_HEAD
            + """
@app.route("/crates", methods=["POST"])
@signed_in
def add():
    return jsonify(ok=True)
"""
        },
        "/crates",
    ),
    (
        "flask-before-request-of-the-blueprint",
        {
            "app.py": FLASK_HEAD
            + """
bp = Blueprint("crates", __name__, url_prefix="/v1")

@bp.before_request
def check():
    if g.get("user") is None:
        abort(401)

@bp.post("/crates")
def add():
    return jsonify(ok=True)

app.register_blueprint(bp)
"""
        },
        "/v1/crates",
    ),
    (
        "flask-before-request-of-the-application-in-another-file",
        {
            "crates.py": """
from flask import Blueprint, jsonify
bp = Blueprint("crates", __name__)

@bp.post("/crates")
def add():
    return jsonify(ok=True)
""",
            "app.py": FLASK_HEAD
            + """
from crates import bp

def check():
    if not session.get("uid"):
        abort(401)

app.before_request(check)
app.register_blueprint(bp, url_prefix="/v1")
""",
        },
        "/v1/crates",
    ),
    (
        "flask-method-view",
        {
            "app.py": FLASK_HEAD
            + """
from flask.views import MethodView

class Crates(MethodView):
    decorators = [signed_in]
    def post(self):
        return jsonify(ok=True)

app.add_url_rule("/crates", view_func=Crates.as_view("crates"))
"""
        },
        "/crates",
    ),
    (
        "flask-library-decorator",
        {
            "app.py": """
from flask import Flask
from flask_login import login_required
app = Flask(__name__)

@app.post("/crates")
@login_required
def add():
    return "ok"
"""
        },
        "/crates",
    ),
    (
        "flask-library-object",
        {
            "app.py": """
from flask import Flask
from flask_httpauth import HTTPTokenAuth
app = Flask(__name__)
auth = HTTPTokenAuth()

@app.post("/crates")
@auth.login_required
def add():
    return "ok"
"""
        },
        "/crates",
    ),
    (
        "flask-check-in-the-body",
        {
            "app.py": FLASK_HEAD
            + """
@app.route("/crates", methods=["POST"])
def add():
    if g.user is None:
        abort(401)
    return jsonify(ok=True)
"""
        },
        "/crates",
    ),
    (
        "fastapi-dependency-of-a-parameter",
        {
            "app.py": FASTAPI_HEAD
            + """
@app.post("/crates")
def add(who: str = Depends(caller)):
    return "ok"
"""
        },
        "/crates",
    ),
    (
        "fastapi-annotated-dependency",
        {
            "app.py": FASTAPI_HEAD
            + """
from typing import Annotated

@app.post("/crates")
def add(who: Annotated[str, Depends(caller)]):
    return "ok"
"""
        },
        "/crates",
    ),
    (
        "fastapi-dependency-of-the-route",
        {
            "app.py": FASTAPI_HEAD
            + """
@app.post("/crates", dependencies=[Depends(caller)])
def add():
    return "ok"
"""
        },
        "/crates",
    ),
    (
        "fastapi-dependency-of-the-router",
        {
            "app.py": FASTAPI_HEAD
            + """
router = APIRouter(prefix="/v1", dependencies=[Depends(caller)])

@router.post("/crates")
def add():
    return "ok"

app.include_router(router)
"""
        },
        "/v1/crates",
    ),
    (
        "fastapi-dependency-of-the-inclusion",
        {
            "crates.py": """
from fastapi import APIRouter
router = APIRouter()

@router.post("/crates")
def add():
    return "ok"
""",
            "app.py": FASTAPI_HEAD
            + """
import crates
app.include_router(crates.router, prefix="/v1", dependencies=[Depends(caller)])
""",
        },
        "/v1/crates",
    ),
    (
        "fastapi-library-scheme",
        {
            "app.py": """
from fastapi import Depends, FastAPI
from fastapi.security import OAuth2PasswordBearer
app = FastAPI()
scheme = OAuth2PasswordBearer(tokenUrl="token")

@app.post("/crates")
def add(token: str = Depends(scheme)):
    return "ok"
"""
        },
        "/crates",
    ),
    (
        "fastapi-http-middleware",
        {
            "app.py": FASTAPI_HEAD
            + """
from fastapi.responses import JSONResponse

@app.middleware("http")
async def every(request, call_next):
    if request.headers.get("authorization") is None:
        return JSONResponse({}, status_code=401)
    return await call_next(request)

@app.post("/crates")
def add():
    return "ok"
"""
        },
        "/crates",
    ),
    (
        "django-decorator",
        {
            "views.py": """
from django.contrib.auth.decorators import login_required
from django.views.decorators.http import require_POST

@login_required
@require_POST
def add(request):
    return None
""",
            "urls.py": """
from django.urls import path
import views
urlpatterns = [path("crates/", views.add)]
""",
        },
        "/crates",
    ),
    (
        "django-wrapped-in-the-urls",
        {
            "views.py": """
from django.views.decorators.http import require_POST
@require_POST
def add(request):
    return None
""",
            "urls.py": """
from django.contrib.auth.decorators import login_required
from django.urls import path
import views
urlpatterns = [path("crates/", login_required(views.add))]
""",
        },
        "/crates",
    ),
    (
        "django-mixin",
        {
            "views.py": """
from django.contrib.auth.mixins import LoginRequiredMixin
from django.views import View
class Crates(LoginRequiredMixin, View):
    def post(self, request):
        return None
""",
            "urls.py": """
from django.urls import path
from views import Crates
urlpatterns = [path("crates/", Crates.as_view())]
""",
        },
        "/crates",
    ),
    (
        "django-method-decorator-and-an-include",
        {
            "crates/views.py": """
from django.contrib.auth.decorators import login_required
from django.utils.decorators import method_decorator
from django.views import View
@method_decorator(login_required, name="dispatch")
class Crates(View):
    def post(self, request):
        return None
""",
            "crates/__init__.py": "",
            "crates/urls.py": """
from django.urls import path
from crates.views import Crates
urlpatterns = [path("add/", Crates.as_view())]
""",
            "site/urls.py": """
from django.urls import include, path
urlpatterns = [path("crates/", include("crates.urls"))]
""",
        },
        "/crates/add",
    ),
    (
        "django-own-middleware",
        {
            "shop/__init__.py": "",
            "shop/middleware.py": """
from django.http import HttpResponseForbidden
class Members:
    def __init__(self, get_response):
        self.get_response = get_response
    def __call__(self, request):
        if not request.user.is_authenticated:
            return HttpResponseForbidden()
        return self.get_response(request)
""",
            "shop/settings.py": """
MIDDLEWARE = ["django.middleware.csrf.CsrfViewMiddleware", "shop.middleware.Members"]
""",
            "shop/views.py": """
from django.views.decorators.http import require_POST
@require_POST
def add(request):
    return None
""",
            "shop/urls.py": """
from django.urls import path
from shop import views
urlpatterns = [path("crates/", views.add)]
""",
        },
        "/crates",
    ),
    (
        "drf-permission-class",
        {
            "views.py": """
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView
class Crates(APIView):
    permission_classes = [IsAuthenticated]
    def post(self, request):
        return None
""",
            "urls.py": """
from django.urls import path
from views import Crates
urlpatterns = [path("crates/", Crates.as_view())]
""",
        },
        "/crates",
    ),
    (
        "drf-default-permission",
        {
            "settings.py": """
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
""",
            "views.py": """
from rest_framework.views import APIView
class Crates(APIView):
    def post(self, request):
        return None
""",
            "urls.py": """
from django.urls import path
from views import Crates
urlpatterns = [path("crates/", Crates.as_view())]
""",
        },
        "/crates",
    ),
    (
        "drf-permissions-chosen-by-the-action",
        {
            "views.py": """
from rest_framework.permissions import IsAdminUser, IsAuthenticated
from rest_framework.views import APIView
class Crates(APIView):
    def get_permissions(self):
        if self.request.method == "POST":
            return [IsAuthenticated()]
        return [IsAdminUser()]
    def post(self, request):
        return None
""",
            "urls.py": """
from django.urls import path
from views import Crates
urlpatterns = [path("crates/", Crates.as_view())]
""",
        },
        "/crates",
    ),
    (
        "drf-function-view",
        {
            "views.py": """
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def add(request):
    return None
""",
            "urls.py": """
from django.urls import path
import views
urlpatterns = [path("crates/", views.add)]
""",
        },
        "/crates",
    ),
    (
        "express-middleware-of-the-route",
        {"app.js": EXPRESS_HEAD + "app.post('/crates', trace, gate, (req, res) => res.end());\n"},
        "/crates",
    ),
    (
        "express-list-of-middleware",
        {"app.js": EXPRESS_HEAD + "app.post('/crates', [trace, gate], (req, res) => res.end());\n"},
        "/crates",
    ),
    (
        "express-route-chain",
        {
            "app.js": EXPRESS_HEAD
            + "router.route('/crates').get(trace).post(gate, (req, res) => res.end());\n"
            + "app.use('/v1', router);\n"
        },
        "/v1/crates",
    ),
    (
        "express-router-use",
        {
            "app.js": EXPRESS_HEAD
            + "router.use(gate);\nrouter.post('/crates', (req, res) => res.end());\n"
        },
        "/crates",
    ),
    (
        "express-guard-at-the-mount-in-another-file",
        {
            "crates.js": """
const router = require('express').Router();
router.post('/crates', (req, res) => res.end());
module.exports = router;
""",
            "app.js": EXPRESS_HEAD + "app.use('/v1', gate, require('./crates'));\n",
        },
        "/v1/crates",
    ),
    (
        "express-application-use-with-a-prefix",
        {
            "app.js": EXPRESS_HEAD
            + "app.use('/v1', gate);\napp.post('/v1/crates', (req, res) => res.end());\n"
        },
        "/v1/crates",
    ),
    (
        "express-library-with-exceptions",
        {
            "app.js": """
const express = require('express');
const { expressjwt: jwt } = require('express-jwt');
const app = express();
app.use(jwt({ secret: process.env.KEY, algorithms: ['HS256'] }).unless({ path: ['/open'] }));
app.post('/crates', (req, res) => res.end());
"""
        },
        "/crates",
    ),
    (
        "express-guard-made-by-a-function",
        {
            "auth.js": """
const jwt = require('jsonwebtoken');
exports.gate = (options) => (req, res, next) => {
  jwt.verify(req.headers.authorization, options.key);
  next();
};
""",
            "app.js": """
const express = require('express');
const { gate } = require('./auth');
const app = express();
const must = gate({ key: process.env.KEY });
app.post('/crates', must, (req, res) => res.end());
""",
        },
        "/crates",
    ),
    (
        "express-wrapped-handler-and-guard",
        {
            "app.js": EXPRESS_HEAD
            + """
const safe = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
app.post('/crates', safe(gate), safe(async (req, res) => { res.end(); }));
"""
        },
        "/crates",
    ),
    (
        "express-routes-given-to-a-function",
        {
            "routes.js": """
module.exports = (app) => { app.post('/crates', (req, res) => res.end()); };
""",
            "app.js": EXPRESS_HEAD + "app.use(gate);\nrequire('./routes')(app);\n",
        },
        "/crates",
    ),
    (
        "koa-router",
        {
            "app.js": """
const Koa = require('koa');
const Router = require('@koa/router');
const app = new Koa();
const router = new Router({ prefix: '/v1' });
const gate = async (ctx, next) => { if (!ctx.state.user) ctx.throw(401); await next(); };
router.post('/crates', gate, async (ctx) => { ctx.body = 'ok'; });
app.use(router.routes());
"""
        },
        "/v1/crates",
    ),
    (
        "koa-application",
        {
            "app.js": """
const Koa = require('koa');
const Router = require('@koa/router');
const app = new Koa();
const router = new Router();
app.use(async (ctx, next) => { if (!ctx.session.uid) ctx.throw(401); await next(); });
router.post('/crates', async (ctx) => { ctx.body = 'ok'; });
app.use(router.routes());
"""
        },
        "/crates",
    ),
    (
        "nest-guard-of-the-controller",
        {
            "crates.ts": """
import { Controller, Post, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
@Controller('crates')
@UseGuards(AuthGuard('jwt'))
export class CratesController {
  @Post('add')
  add() { return 1; }
}
"""
        },
        "/crates/add",
    ),
    (
        "nest-own-guard-of-the-method",
        {
            "guard.ts": """
import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
@Injectable()
export class Members implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    return Boolean(context.switchToHttp().getRequest().user);
  }
}
""",
            "crates.ts": """
import { Controller, Post, UseGuards } from '@nestjs/common';
import { Members } from './guard';
@Controller('crates')
export class CratesController {
  @Post('add')
  @UseGuards(Members)
  add() { return 1; }
}
""",
        },
        "/crates/add",
    ),
]


@pytest.mark.parametrize(
    ("files", "text"), [case[1:] for case in GUARDED], ids=[case[0] for case in GUARDED]
)
def test_a_guard_that_can_refuse_counts(tmp_path: Path, files: dict[str, str], text: str) -> None:
    access, candidates = analyse(tmp_path, files)
    found = [item for item in access.endpoints if item.path == text and item.changes_state]
    assert [item.protection for item in found] == ["guarded"], access.endpoints
    assert rules(candidates) == []


OPEN: list[tuple[str, dict[str, str]]] = [
    (
        "flask-other-decorator",
        {
            "app.py": FLASK_HEAD
            + """
@app.route("/crates", methods=["POST"])
@logged
def add():
    return jsonify(ok=True)

@app.post("/other")
@signed_in
def other():
    return "ok"
"""
        },
    ),
    (
        "flask-guard-of-another-blueprint",
        {
            "app.py": FLASK_HEAD
            + """
bp = Blueprint("crates", __name__)
inner = Blueprint("inner", __name__)

@inner.before_request
def check():
    if g.get("user") is None:
        abort(401)

@inner.post("/other")
def other():
    return "ok"

@bp.post("/crates")
def add():
    return jsonify(ok=True)

app.register_blueprint(bp)
app.register_blueprint(inner)
"""
        },
    ),
    (
        "fastapi-dependency-that-is-no-guard",
        {
            "app.py": FASTAPI_HEAD
            + """
@app.post("/crates")
def add(limit: int = Depends(paging)):
    return "ok"

@app.post("/other")
def other(who: str = Depends(caller)):
    return "ok"
"""
        },
    ),
    (
        "django-csrf-only",
        {
            "views.py": """
from django.contrib.auth.decorators import login_required
from django.views.decorators.http import require_POST
@require_POST
def add(request):
    return None
@login_required
def other(request):
    return None
""",
            "urls.py": """
from django.urls import path
import views
urlpatterns = [path("crates/", views.add), path("other/", views.other)]
""",
        },
    ),
    (
        "express-guard-registered-after-the-route",
        {
            "app.js": EXPRESS_HEAD
            + """
router.post('/crates', (req, res) => res.end());
router.use(gate);
router.post('/other', (req, res) => res.end());
app.use(router);
"""
        },
    ),
    (
        "express-guard-for-another-prefix",
        {
            "app.js": EXPRESS_HEAD
            + """
app.use('/admin', gate);
app.post('/crates', (req, res) => res.end());
app.post('/admin/crates', (req, res) => res.end());
"""
        },
    ),
    (
        "express-exception-of-the-library",
        {
            "app.js": """
const express = require('express');
const { expressjwt: jwt } = require('express-jwt');
const app = express();
app.use(jwt({ secret: process.env.KEY }).unless({ path: ['/crates'] }));
app.post('/crates', (req, res) => res.end());
app.post('/other', (req, res) => res.end());
"""
        },
    ),
    (
        "express-router-also-mounted-without-its-guard",
        {
            "app.js": EXPRESS_HEAD
            + """
router.post('/crates', (req, res) => res.end());
app.use('/v1', gate, router);
app.use('/v0', router);
app.post('/other', gate, (req, res) => res.end());
"""
        },
    ),
    (
        "nest-controller-without-guard",
        {
            "crates.ts": """
import { Controller, Post, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
@Controller('crates')
export class CratesController {
  @Post()
  add() { return 1; }
  @Post('other')
  @UseGuards(AuthGuard('jwt'))
  other() { return 1; }
}
"""
        },
    ),
]


@pytest.mark.parametrize("files", [case[1] for case in OPEN], ids=[case[0] for case in OPEN])
def test_a_state_change_without_a_guard_is_reported(tmp_path: Path, files: dict[str, str]) -> None:
    access, candidates = analyse(tmp_path, files)
    (found,) = [item for item in access.endpoints if item.path.endswith("/crates")
                and "admin" not in item.path]  # fmt: skip
    assert found.protection == "unguarded"
    assert [rule for rule, _, _ in rules(candidates)] == ["unguarded_state_change"]
    assert candidates[0].primary_location.start_line == found.location.start_line
    assert candidates[0].engine_severity == "high"


def test_a_guard_with_an_empty_body_is_unverified(tmp_path: Path) -> None:
    code = """
from flask import Flask
app = Flask(__name__)

def require_login(view):
    return view

@app.post("/crates")
@require_login
def add():
    return "ok"

@app.post("/boxes")
@require_login
def boxes():
    return "ok"
"""
    access, candidates = analyse(tmp_path, {"app.py": code})
    assert {item.protection for item in access.endpoints} == {"unverified"}
    assert rules(candidates) == [("unverified_guard", "app.py", 5)]
    assert candidates[0].kind == "hotspot"


def test_a_guard_whose_code_is_not_there_is_unverified(tmp_path: Path) -> None:
    code = """
from flask import Flask
from company_auth import require_login
app = Flask(__name__)

@app.post("/crates")
@require_login
def add():
    return "ok"
"""
    access, candidates = analyse(tmp_path, {"app.py": code})
    assert route(access, "/crates").protection == "unverified"
    ((rule, _, line),) = rules(candidates)
    assert (rule, line) == ("unverified_guard", 8)
    assert candidates[0].engine_severity == "low"


SIBLINGS = (
    EXPRESS_HEAD
    + """
app.get('/crates', gate, (req, res) => res.json([]));
app.post('/crates', gate, (req, res) => res.end());
app.put('/crates/:id', gate, (req, res) => res.end());
app.delete('/crates/:id', (req, res) => res.end());
app.get('/colours', (req, res) => res.json(['red']));
app.get('/health', (req, res) => res.end());
app.post('/login', (req, res) => res.end());
"""
)


def test_the_exception_among_guarded_routes_is_reported(tmp_path: Path) -> None:
    _, candidates = analyse(tmp_path, {"app.js": SIBLINGS.replace("app.get('/colours'", "//")})
    assert rules(candidates) == [("unguarded_sibling", "app.js", 14)]
    assert candidates[0].engine_severity == "high"


def test_two_thirds_of_the_group_make_the_rule(tmp_path: Path) -> None:
    """Three of five guarded: the reader may be meant, the state change still is not."""
    access, candidates = analyse(tmp_path, {"app.js": SIBLINGS})
    assert rules(candidates) == [("unguarded_state_change", "app.js", 14)]
    assert route(access, "/health").note == "health"
    assert route(access, "/login").note == "sign-in"


def test_a_project_without_any_guard_gets_points_to_look_at(tmp_path: Path) -> None:
    code = EXPRESS_HEAD + "app.post('/crates', (req, res) => res.end());\n"
    _, candidates = analyse(tmp_path, {"app.js": code})
    assert [(c.kind, c.engine_severity) for c in candidates] == [("hotspot", "low")]


def test_a_webhook_is_guarded_by_its_signature(tmp_path: Path) -> None:
    signed = """
import hmac
from flask import Flask, abort, request
app = Flask(__name__)

@app.post("/hooks/paid")
def paid():
    if not hmac.compare_digest(request.headers["X-Sign"], digest(request.data)):
        abort(400)
    return "ok"

@app.post("/hooks/sent")
def sent():
    return "ok"
"""
    access, candidates = analyse(tmp_path, {"app.py": signed})
    assert route(access, "/hooks/paid").protection == "guarded"
    assert rules(candidates) == [("unguarded_state_change", "app.py", 13)]


def test_a_route_the_code_declares_open_is_not_reported(tmp_path: Path) -> None:
    files = {
        "settings.py": 'REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": '
        '["rest_framework.permissions.IsAuthenticated"]}\n',
        "views.py": """
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView
class Contact(APIView):
    permission_classes = [AllowAny]
    def post(self, request):
        return None
""",
        "urls.py": """
from django.urls import path
from views import Contact
urlpatterns = [path("contact/", Contact.as_view())]
""",
    }
    access, candidates = analyse(tmp_path, files)
    assert route(access, "/contact").protection == "open"
    assert candidates == []


def test_a_call_of_another_library_is_not_a_route(tmp_path: Path) -> None:
    code = """
const axios = require('axios');
const app = require('express')();
const http = axios.create();
function save(form, seen, text) {
  http.post('/images/gallery', form);
  axios.post('/images', form, (reply) => reply);
  seen.delete(form.id, 1);
  text.delete(4, 1);
  new Map().get('/a', () => null);
}
"""
    access, candidates = analyse(tmp_path, {"app.js": code})
    assert (access.endpoints, candidates) == ((), [])
