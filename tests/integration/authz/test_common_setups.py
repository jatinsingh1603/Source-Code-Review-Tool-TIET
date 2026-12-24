"""Set-ups that the guides of the frameworks teach: wrappers, global guards, extensions (E17)."""

from pathlib import Path

import pytest

from tests.support.authz_project import analyse, route, rules

JWT_GUARD = """
import { AuthGuard } from '@nestjs/passport';
export class JwtAuthGuard extends AuthGuard('jwt') {}
"""
CONTROLLER = """
import { Controller, Post, Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { ThrottlerGuard } from '@nestjs/throttler';
import { JwtAuthGuard } from './guard';
@Module({ controllers: [Crates], providers: [{ provide: APP_GUARD, useClass: %s }] })
export class AppModule {}
@Controller('crates')
export class Crates { @Post() add() { return 1; } }
"""
MIDDLEWARE = """
const asyncHandler = require('express-async-handler');
const jwt = require('jsonwebtoken');
const protect = asyncHandler(async (req, res, next) => {
  try {
    const claims = jwt.verify(req.headers.authorization, process.env.KEY);
    req.user = await Member.findById(claims.id);
    next();
  } catch (error) {
    res.status(401);
    throw new Error('no');
  }
});
const chief = (req, res, next) => {
  if (req.user && req.user.isAdmin) {
    next();
  } else {
    res.status(403);
    throw new Error('no');
  }
};
module.exports = { protect, chief };
"""
EXPRESS = """
const express = require('express');
const { protect, chief } = require('./gate');
const router = express.Router();
router.put('/crates/:id', [protect, chief], async (req, res) => {
  const crate = await Crate.findById(req.params.id);
  await crate.save();
});
router.delete('/crates/:id', protect, async (req, res) => {
  await Crate.findByIdAndDelete(req.params.id);
});
module.exports = router;
"""
RESTFUL = """
from flask import Flask, abort, session
from flask_restful import Api, Resource
app = Flask(__name__)

@app.before_request
def check():
    if "member" not in session:
        abort(401)

class Crates(Resource):
    def post(self):
        return ""

"""
VIEWSET = """
from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny, IsAdminUser, IsAuthenticated
class Crates(viewsets.ReadOnlyModelViewSet):
    permission_classes = [IsAuthenticated]
    def get_queryset(self):
        return Crate.objects.filter(owner=self.request.user)
    @action(detail=True, methods=["post"])
    def seal(self, request, pk=None):
        self.get_object().seal()
    @action(detail=True, methods=["post"], url_path="break-open", permission_classes=[IsAdminUser])
    def crack(self, request, pk=None):
        Crate.objects.get(pk=pk).crack()
    @action(detail=False, methods=["post"], permission_classes=[AllowAny])
    def suggest(self, request):
        return None
"""


def test_a_guard_wrapped_by_a_helper_in_another_file_counts(tmp_path: Path) -> None:
    access, candidates = analyse(tmp_path, {"gate.js": MIDDLEWARE, "crates.js": EXPRESS})
    assert {item.protection for item in access.endpoints} == {"guarded"}
    # who is let in by ``req.user.isAdmin`` may see the crates of others; ``protect`` alone does not
    assert route(access, "/crates/:id", "PUT").ownership == "role"
    assert rules(candidates) == [("object_without_owner_check", "crates.js", 10)]


def test_a_guard_class_that_only_extends_the_one_of_the_library_counts(tmp_path: Path) -> None:
    code = """
import { Controller, Post, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from './guard';
@Controller('crates')
@UseGuards(JwtAuthGuard)
export class Crates { @Post() add() { return 1; } }
"""
    access, candidates = analyse(tmp_path, {"guard.ts": JWT_GUARD, "crates.ts": code})
    assert route(access, "/crates").protection == "guarded"
    assert candidates == []


@pytest.mark.parametrize(
    ("guard", "protection"), [("JwtAuthGuard", "guarded"), ("ThrottlerGuard", "unguarded")]
)
def test_a_guard_provided_for_the_whole_application(
    tmp_path: Path, guard: str, protection: str
) -> None:
    """A limit on the number of requests is a guard by name only, and not one of callers."""
    files = {"guard.ts": JWT_GUARD, "app.ts": CONTROLLER % guard}
    access, _ = analyse(tmp_path, files)
    assert route(access, "/crates").protection == protection


@pytest.mark.parametrize(
    "made",
    [
        'api = Api(app)\napi.add_resource(Crates, "/crates")\n',
        'api = Api()\napi.add_resource(Crates, "/crates")\napi.init_app(app)\n',
    ],
)
def test_the_resources_of_an_api_are_guarded_by_its_application(tmp_path: Path, made: str) -> None:
    access, candidates = analyse(tmp_path, {"app.py": RESTFUL + made})
    assert route(access, "/crates").protection == "guarded"
    assert candidates == []


def test_an_api_of_another_application_is_not(tmp_path: Path) -> None:
    code = RESTFUL + 'api = Api(Flask("other"))\napi.add_resource(Crates, "/crates")\n'
    access, _ = analyse(tmp_path, {"app.py": code})
    assert route(access, "/crates").protection == "unguarded"


OPTIONAL = [
    (
        "app.py",
        """
from flask import Flask
from flask_jwt_extended import jwt_required
app = Flask(__name__)
@app.post("/crates")
@jwt_required(optional=True)
def crates():
    return ""
@app.post("/boxes")
@jwt_required()
def boxes():
    return ""
""",
    ),
    (
        "app.py",
        """
from fastapi import Depends, FastAPI
from fastapi.security import HTTPBearer
app = FastAPI()
loose = HTTPBearer(auto_error=False)
strict = HTTPBearer()
@app.post("/crates")
def crates(token=Depends(loose)):
    return ""
@app.post("/boxes")
def boxes(token=Depends(strict)):
    return ""
""",
    ),
    (
        "app.js",
        """
const app = require('express')();
const { expressjwt } = require('express-jwt');
app.post('/crates', expressjwt({ secret: KEY, credentialsRequired: false }), (req, res) => 1);
app.post('/boxes', expressjwt({ secret: KEY }), (req, res) => 1);
""",
    ),
]


@pytest.mark.parametrize(("name", "code"), OPTIONAL, ids=["flask", "fastapi", "express"])
def test_a_guard_that_is_told_to_let_strangers_pass_is_none(
    tmp_path: Path, name: str, code: str
) -> None:
    access, candidates = analyse(tmp_path, {name: code})
    assert route(access, "/crates").protection == "unguarded"
    assert route(access, "/boxes").protection == "guarded"
    assert [rule for rule, _, _ in rules(candidates)] == ["unguarded_state_change"]


@pytest.mark.parametrize(
    ("options", "protection", "expected"),
    [
        ("", "guarded", []),
        (  # whoever writes the token chooses the member, too
            ', options={"verify_signature": False}',
            "unverified",
            ["object_without_owner_check", "unverified_guard"],
        ),
    ],
)
def test_a_token_that_is_only_read_proves_nothing(
    tmp_path: Path, options: str, protection: str, expected: list[str]
) -> None:
    code = f"""
import jwt
from fastapi import Depends, FastAPI, Header
app = FastAPI()
def current_user(authorization: str = Header()):
    claims = jwt.decode(authorization, KEY, algorithms=["HS256"]{options})
    return db.members.find_one(claims["member_id"])
@app.post("/crates")
def crates(user=Depends(current_user)):
    return ""
"""
    access, candidates = analyse(tmp_path, {"app.py": code})
    assert route(access, "/crates").protection == protection
    assert sorted(rule for rule, _, _ in rules(candidates)) == expected


def test_a_table_of_routes_belongs_to_the_application_it_is_given(tmp_path: Path) -> None:
    code = """
from aiohttp import web

@web.middleware
async def gate(request, handler):
    if "Authorization" not in request.headers:
        raise web.HTTPUnauthorized()
    return await handler(request)

async def add(request):
    return web.Response()

routes = web.RouteTableDef()

@routes.post("/sacks")
async def sacks(request):
    return web.Response()

inside = web.Application(middlewares=[gate])
inside.add_routes([web.post("/crates", add)])
inside.add_routes(routes)
inside.router.add_post("/tins", add)
outside = web.Application()
outside.add_routes([web.post("/boxes", add)])
"""
    access, candidates = analyse(tmp_path, {"app.py": code})
    assert {item.path: item.protection for item in access.endpoints} == {
        "/crates": "guarded", "/sacks": "guarded", "/tins": "guarded", "/boxes": "unguarded",
    }  # fmt: skip
    assert len(rules(candidates)) == 1


def test_a_hook_of_fastify_runs_before_the_routes(tmp_path: Path) -> None:
    code = """
const app = require('fastify')();
app.addHook('%s', async (request, reply) => {
  if (!request.headers.authorization) reply.code(401).send();
});
app.post('/crates', async (request, reply) => 1);
"""
    access, _ = analyse(tmp_path / "a", {"app.js": code % "onRequest"})
    assert route(access, "/crates").protection == "guarded"
    access, _ = analyse(tmp_path / "b", {"app.js": code % "onResponse"})
    assert route(access, "/crates").protection == "unguarded"


def test_a_page_for_administrators_that_anybody_can_read_is_reported(tmp_path: Path) -> None:
    code = """
const app = require('express')();
const gate = (req, res, next) => { if (!req.user) return res.sendStatus(401); next(); };
app.get('/admin/crates', (req, res) => res.json([]));
app.get('/admin/login', (req, res) => res.end());
app.get('/admin/boxes', gate, (req, res) => res.json([]));
app.get('/crates', (req, res) => res.json([]));
app.get('/administer-first-aid', (req, res) => res.json([]));
"""
    _, candidates = analyse(tmp_path, {"app.js": code})
    assert rules(candidates) == [("unguarded_admin_route", "app.js", 4)]
    assert (candidates[0].kind, candidates[0].engine_severity) == ("vulnerability", "medium")


def test_an_action_of_a_viewset_has_its_route_and_its_own_permissions(tmp_path: Path) -> None:
    files = {
        "views.py": VIEWSET,
        "urls.py": """
from django.urls import include, path
from rest_framework.routers import DefaultRouter
from views import Crates
router = DefaultRouter()
router.register("crates", Crates)
urlpatterns = [path("api/", include(router.urls))]
""",
    }
    access, candidates = analyse(tmp_path, files)
    seal = route(access, "/api/crates/<pk>/seal")
    assert (seal.method, seal.protection, seal.ownership) == ("POST", "guarded", "checked")
    assert route(access, "/api/crates/<pk>/break-open").ownership == "role"
    assert route(access, "/api/crates/suggest").protection == "open"
    assert candidates == []


def test_a_view_named_in_the_urls_is_one_route(tmp_path: Path) -> None:
    files = {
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
    }
    access, _ = analyse(tmp_path, files)
    assert [(item.method, item.path) for item in access.endpoints] == [("POST", "/crates")]
