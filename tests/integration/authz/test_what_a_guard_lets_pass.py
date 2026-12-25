"""A guard is read for each route: what it asks of the path and the method decides (E17)."""

from pathlib import Path

import pytest

from tests.support.authz_project import analyse, rules

FLASK = """
from flask import Flask, abort, redirect, request, session
app = Flask(__name__)
"""
FASTAPI = """
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Response
app = FastAPI()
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
    """The protection of each route by its text, or by method and text where the text is shared."""
    access, _ = analyse(root, files)
    texts = [item.path for item in access.endpoints]
    return {
        item.path if texts.count(item.path) == 1 else f"{item.method} {item.path}": item.protection
        for item in access.endpoints
    }


def express(middleware: str, *routes: str) -> dict[str, str]:
    handlers = "".join(f"app.post('{text}', (req, res) => res.end());\n" for text in routes)
    return {"app.js": f"{EXPRESS}{middleware}\n{handlers}"}


def flask(before: str, *routes: str) -> dict[str, str]:
    body = "".join(f"    {line}\n" for line in before.splitlines())
    handlers = "".join(
        f"@app.post('{text}')\ndef add{at}():\n    return ''\n" for at, text in enumerate(routes)
    )
    return {"app.py": f"{FLASK}{handlers}@app.before_request\ndef first():\n{body}"}


STRANGER = "if (!req.session.uid) return res.status(401).end();"


@pytest.mark.parametrize(
    "middleware",
    [
        "app.use((req, res, next) => { if (req.path.startsWith('/v2') && !req.session.uid)"
        " return res.status(401).end(); next(); });",
        "app.use((req, res, next) => { if (!req.path.startsWith('/v2')) return next();"
        f" {STRANGER} next(); }});",
        f"app.use((req, res, next) => {{ if (req.path === '/v1/crates') return next(); {STRANGER}"
        " next(); });",
        "const OPEN = ['/v1/crates'];\napp.use((req, res, next) => {"
        f" if (OPEN.includes(req.path)) return next(); {STRANGER} next(); }});",
        "const OPEN = new Set(['/v1/crates']);\napp.use((req, res, next) => {"
        f" if (OPEN.has(req.originalUrl)) return next(); {STRANGER} next(); }});",
        "const OPEN = ['/hooks', '/v1'];\napp.use((req, res, next) => {"
        f" if (OPEN.some((p) => req.path.startsWith(p))) return next(); {STRANGER} next(); }});",
    ],
    ids=["only", "unless", "equal", "list", "set", "some"],
)
def test_a_middleware_of_express_says_which_paths_it_is_about(
    tmp_path: Path, middleware: str
) -> None:
    found = protections(tmp_path, express(middleware, "/v1/crates", "/v2/crates"))
    assert found == {"/v1/crates": "unguarded", "/v2/crates": "guarded"}


@pytest.mark.parametrize(
    "before",
    [
        "if request.path.startswith('/v2') and 'uid' not in session:\n    abort(401)",
        "if request.path in ('/v1/crates', '/login'):\n    return None\n"
        "if 'uid' not in session:\n    abort(401)",
        "path = request.path\nif path != '/v1/crates':\n    if 'uid' not in session:\n"
        "        return redirect('/login')",
        "if any(request.path.startswith(p) for p in ('/hooks', '/v1/')):\n    return None\n"
        "if 'uid' not in session:\n    abort(401)",
        "if request.endpoint in ['login', 'add0']:\n    return None\n"
        "if 'uid' not in session:\n    abort(401)",
    ],
    ids=["only", "list", "nested", "any", "endpoint"],
)
def test_a_function_before_every_request_of_flask_does_too(tmp_path: Path, before: str) -> None:
    found = protections(tmp_path, flask(before, "/v1/crates", "/v2/crates"))
    assert found == {"/v1/crates": "unguarded", "/v2/crates": "guarded"}


def test_a_question_that_cannot_be_answered_leaves_the_guard(tmp_path: Path) -> None:
    """A pattern, a list read at run time and a parameter in the text say nothing for certain."""
    before = """if PATTERN.match(request.path) or request.path in load_open_paths():
    return None
if request.path == '/crates/7':
    return None
if 'uid' not in session:
    abort(401)"""
    found = protections(tmp_path, flask(before, "/crates", "/crates/<int:crate_id>"))
    assert set(found.values()) == {"guarded"}


def test_express_takes_the_mount_from_the_path(tmp_path: Path) -> None:
    files = {
        "app.js": f"""{EXPRESS}
app.use('/api', (req, res, next) => {{
  if (req.path === '/hooks') return next();
  {STRANGER}
  next();
}});
app.use('/api', require('./routes'));
""",
        "routes.js": """
const router = require('express').Router();
router.post('/hooks', (req, res) => res.end());
router.post('/crates', (req, res) => res.end());
module.exports = router;
""",
    }
    found = protections(tmp_path, files)
    assert found == {"/api/hooks": "unguarded", "/api/crates": "guarded"}


def test_a_guard_for_writing_leaves_reading_open(tmp_path: Path) -> None:
    """The code says that anybody may read; a page for administrators is still a finding."""
    code = f"""{EXPRESS}
app.use((req, res, next) => {{ if (req.method === 'GET') return next(); {STRANGER} next(); }});
app.get('/crates', (req, res) => res.end());
app.post('/crates', (req, res) => res.end());
app.get('/admin/crates', (req, res) => res.end());
"""
    access, candidates = analyse(tmp_path, {"app.js": code})
    found = {f"{item.method} {item.path}": item.protection for item in access.endpoints}
    assert found == {
        "GET /crates": "open", "POST /crates": "guarded", "GET /admin/crates": "unguarded",
    }  # fmt: skip
    assert [rule for rule, _, _ in rules(candidates)] == ["unguarded_admin_route"]


def test_a_guard_for_reading_leaves_writing_without_one(tmp_path: Path) -> None:
    code = f"""{EXPRESS}
app.use((req, res, next) => {{ if (req.method === 'GET') {{ {STRANGER} }} next(); }});
app.get('/crates', (req, res) => res.end());
app.post('/crates', (req, res) => res.end());
"""
    access, candidates = analyse(tmp_path, {"app.js": code})
    found = {item.method: item.protection for item in access.endpoints}
    assert found == {"GET": "guarded", "POST": "unguarded"}
    assert [rule for rule, _, _ in rules(candidates)] == ["unguarded_state_change"]


def test_a_permission_class_that_lets_everybody_read(tmp_path: Path) -> None:
    files = {
        "views.py": """
from rest_framework.permissions import SAFE_METHODS, BasePermission
from rest_framework.views import APIView
class Writers(BasePermission):
    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        return request.user.is_authenticated
class Crates(APIView):
    permission_classes = [Writers]
    def get(self, request):
        return None
    def post(self, request):
        return None
""",
        "urls.py": """
from django.urls import path
import views
urlpatterns = [path("crates/", views.Crates.as_view())]
""",
    }
    access, candidates = analyse(tmp_path, files)
    found = {item.method: item.protection for item in access.endpoints}
    assert found == {"GET": "open", "POST": "guarded"}
    assert candidates == []


# --- what refuses for another reason than who is calling -----------------------------------------


@pytest.mark.parametrize(
    "middleware",
    [
        "function csrfCheck(req, res, next) {"
        " if (req.headers['x-csrf-token'] !== req.cookies.csrf) return res.status(403).end();"
        " next(); }\napp.use(csrfCheck);",
        "app.use((req, res, next) => {"
        " if (req.get('X-CSRF-Token') !== req.cookies.csrfToken) return res.status(403).end();"
        " next(); });",
        "function rateLimit(req, res, next) {"
        " if (hits[req.user.id] > 10) return res.status(403).end(); next(); }\napp.use(rateLimit);",
        "app.use((req, res, next) => {"
        " if (req.body.size > 10) return res.status(403).end(); next(); });",
        "app.use((err, req, res, next) => {"
        " if (err.name === 'UnauthorizedError') return res.status(401).end(); next(err); });",
        "function onError(err, req, res, next) { return res.status(401).end(); }\n"
        "app.use(onError);",
    ],
    ids=["forgery", "forgery-inline", "limit", "size", "error", "error-named"],
)
def test_a_refusal_that_does_not_ask_who_is_calling_is_no_guard(
    tmp_path: Path, middleware: str
) -> None:
    assert protections(tmp_path, express(middleware, "/crates")) == {"/crates": "unguarded"}


@pytest.mark.parametrize(
    "check",
    [
        "if (!req.user) return res.status(403).end(); next();",
        "if (!perms.canEdit(req)) return res.status(403).end(); next();",
        "req.user.isAdmin ? next() : res.status(403).end();",
        "if (!isAdmin(req)) return res.sendStatus(403); next();",
        "if (!perms.allow(req)) return res.sendStatus(403); next();",
        "if (req.get('X-API-Key') !== KEY) return res.sendStatus(403); next();",
        "if (!sessions.get(req.cookies.sid)) return res.sendStatus(403); next();",
    ],
)
def test_a_forbidden_that_depends_on_the_caller_is(tmp_path: Path, check: str) -> None:
    middleware = f"const perms = require('./perms');\napp.use((req, res, next) => {{ {check} }});"
    assert protections(tmp_path, express(middleware, "/crates")) == {"/crates": "guarded"}


@pytest.mark.parametrize("name", ["x_api_key", "apikey", "x_internal_secret"])
def test_a_key_in_a_header_of_fastapi_says_who_is_calling(tmp_path: Path, name: str) -> None:
    code = f"""{FASTAPI}
def known({name}: str = Header()):
    if {name} != KEY:
        raise HTTPException(status_code=403)

@app.post("/crates", dependencies=[Depends(known)])
def crates():
    return ""
"""
    assert protections(tmp_path, {"app.py": code}) == {"/crates": "guarded"}


def test_a_handler_that_forbids_a_size_is_not_guarded(tmp_path: Path) -> None:
    code = f"""{FLASK}
@app.post("/crates")
def crates():
    if request.json["size"] > 5:
        abort(403)
    return ""

@app.post("/boxes")
def boxes():
    if not session.get("uid"):
        abort(403)
    return ""
"""
    found = protections(tmp_path, {"app.py": code})
    assert found == {"/crates": "unguarded", "/boxes": "guarded"}


# --- a token that is checked, and an answer that nobody looks at ---------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("try { req.user = jwt.verify(token, KEY); } catch (e) {} next();", "unguarded"),
        ("try { req.user = jwt.verify(token, KEY); } catch (e) { log(e); } next();", "unguarded"),
        ("jwt.verify(token, KEY, (err, user) => { req.user = user; next(); });", "unguarded"),
        ("req.user = jwt.verify(token, KEY); next();", "guarded"),
        (
            "try { req.user = jwt.verify(token, KEY); next(); } catch (e) { res.redirect('/in'); }",
            "guarded",
        ),
        (
            "try { req.user = jwt.verify(token, KEY); next(); } catch (e) { next(e); }",
            "guarded",
        ),
        (
            "jwt.verify(token, KEY, (err, user) => { if (err) return res.sendStatus(403);"
            " req.user = user; next(); });",
            "guarded",
        ),
    ],
    ids=["swallowed", "logged", "callback", "thrown", "redirect", "passed-on", "callback-refuses"],
)
def test_a_token_that_may_be_invalid_proves_nothing(
    tmp_path: Path, body: str, expected: str
) -> None:
    middleware = f"""const jwt = require('jsonwebtoken');
app.use((req, res, next) => {{ const token = req.headers.authorization; {body} }});"""
    assert protections(tmp_path, express(middleware, "/crates")) == {"/crates": expected}


@pytest.mark.parametrize(
    ("caught", "expected"),
    [("return None", "unguarded"), ("raise HTTPException(status_code=401)", "guarded")],
)
def test_the_same_for_a_dependency_of_fastapi(tmp_path: Path, caught: str, expected: str) -> None:
    code = f"""{FASTAPI}
import jwt
def reader(authorization: str = Header(None)):
    try:
        return jwt.decode(authorization, "key", algorithms=["HS256"])
    except Exception:
        {caught}

@app.post("/crates")
def crates(its=Depends(reader)):
    return ""
"""
    assert protections(tmp_path, {"app.py": code}) == {"/crates": expected}


# --- guards that have a name for all of them -----------------------------------------------------


def test_a_list_of_guards_with_a_name_is_taken_apart(tmp_path: Path) -> None:
    files = {
        "app.js": f"""{EXPRESS}
const {{ chain }} = require('./chains');
const own = [gate];
app.post('/a', own, (req, res) => res.end());
app.post('/b', ...own, (req, res) => res.end());
app.post('/c', chain, (req, res) => res.end());
app.post('/d', [], (req, res) => res.end());
""",
        "chains.js": """
const auth = (req, res, next) => (req.user ? next() : res.sendStatus(401));
module.exports = { chain: [auth] };
""",
    }
    found = protections(tmp_path, files)
    assert found == {"/a": "guarded", "/b": "guarded", "/c": "guarded", "/d": "unguarded"}


def test_the_dependencies_of_fastapi_can_be_a_list_with_a_name(tmp_path: Path) -> None:
    code = f"""{FASTAPI}
def caller(x_token: str = Header()):
    if x_token != "a":
        raise HTTPException(status_code=401)
PROTECTED = [Depends(caller)]
router = APIRouter(dependencies=PROTECTED)

@app.post("/crates", dependencies=PROTECTED)
def crates():
    return ""

@router.post("/boxes")
def boxes():
    return ""

app.include_router(router)
"""
    assert set(protections(tmp_path, {"app.py": code}).values()) == {"guarded"}


def test_a_class_guard_that_always_says_yes_is_unverified(tmp_path: Path) -> None:
    """Its place says that it is meant to be a guard, whatever its name is."""
    code = """
import { CanActivate, Controller, Injectable, Post, UseGuards } from '@nestjs/common';
@Injectable()
export class Door implements CanActivate {
  canActivate() { return true; }
}
@Controller('crates')
@UseGuards(Door)
export class Crates {
  @Post() add() { return 1; }
}
"""
    access, candidates = analyse(tmp_path, {"crates.ts": code})
    assert [item.protection for item in access.endpoints] == ["unverified"]
    assert rules(candidates) == [("unverified_guard", "crates.ts", 5)]


def test_a_permission_of_the_library_that_lets_everybody_read(tmp_path: Path) -> None:
    files = {
        "views.py": """
from rest_framework.permissions import IsAuthenticatedOrReadOnly
from rest_framework.views import APIView
class Crates(APIView):
    permission_classes = [IsAuthenticatedOrReadOnly]
    def get(self, request):
        return None
    def post(self, request):
        return None
""",
        "urls.py": """
from django.urls import path
import views
urlpatterns = [path("crates/", views.Crates.as_view())]
""",
    }
    access, candidates = analyse(tmp_path, files)
    found = {item.method: item.protection for item in access.endpoints}
    assert found == {"GET": "open", "POST": "guarded"}
    assert candidates == []


@pytest.mark.parametrize(("returned", "expected"), [("inner", "guarded"), ("view", "unverified")])
def test_a_decorator_that_forgets_its_wrapper_guards_nothing(
    tmp_path: Path, returned: str, expected: str
) -> None:
    code = f"""{FLASK}
from functools import wraps
def auth_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return view(*args, **kwargs)
    return {returned}

@app.post("/crates")
@auth_required
def crates():
    return ""
"""
    assert protections(tmp_path, {"app.py": code}) == {"/crates": expected}
