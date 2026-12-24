"""Who may see the record a request names: checks on the right object, on the wrong one, on none."""

from pathlib import Path

import pytest

from tests.support.authz_project import analyse, rules

EXPRESS = """
const express = require('express');
const app = express();
function gate(req, res, next) {
  if (!req.session.uid) return res.status(401).end();
  req.user = { id: req.session.uid, role: 'x' };
  next();
}
app.use(gate);
"""
FLASK = """
from functools import wraps
from flask import Flask, abort, g, jsonify, request, session

app = Flask(__name__)

def signed_in(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        g.member = {"id": session["uid"]}
        return view(*args, **kwargs)
    return inner
"""
FASTAPI = """
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import select

app = FastAPI()

def get_db():
    yield None

def current(token: str = Depends(scheme)):
    if not token:
        raise HTTPException(status_code=401)
    return find_member(token)
"""


def in_express(code: str) -> str:
    return EXPRESS + code


def in_flask(code: str) -> str:
    return FLASK + code


def in_fastapi(code: str) -> str:
    return FASTAPI + code


MISSING: list[tuple[str, dict[str, str], int]] = [
    (
        "express-find-by-id",
        {
            "app.js": in_express(
                """app.get('/crates/:id', async (req, res) => {
  const crate = await Crate.findById(req.params.id);
  res.json(crate);
});
"""
            )
        },
        11,
    ),
    (
        "express-find-by-id-in-a-promise",
        {
            "app.js": in_express(
                """app.get('/crates/:id', (req, res) => {
  Crate.findById(req.params.id).then((crate) => res.json(crate));
});
"""
            )
        },
        11,
    ),
    (
        "express-destructured-and-an-existence-check",
        {
            "app.js": in_express(
                """app.get('/crates/:id', async (req, res) => {
  const { id } = req.params;
  const crate = await Crate.findOne({ _id: id });
  if (!crate) return res.sendStatus(404);
  res.json(crate);
});
"""
            )
        },
        12,
    ),
    (
        "express-check-on-the-wrong-object",
        {
            "app.js": in_express(
                """app.get('/shops/:shop/crates/:id', async (req, res) => {
  const shop = await Shop.findById(req.params.shop);
  if (shop.memberId !== req.user.id) return res.sendStatus(403);
  const crate = await Crate.findById(req.params.id);
  res.json(crate);
});
"""
            )
        },
        13,
    ),
    (
        "express-in-a-service",
        {
            "crates.js": """
class Crates {
  constructor(db) { this.db = db; }
  one(id) { return this.db.collection('crates').findOne({ _id: id }); }
}
module.exports = new Crates(connect());
""",
            "app.js": in_express(
                """const crates = require('./crates');
app.get('/crates/:id', async (req, res) => {
  res.json(await crates.one(req.params.id));
});
"""
            ),
        },
        12,
    ),
    (
        "flask-sql",
        {
            "app.py": in_flask(
                """
@app.get("/crates/<int:crate_id>")
@signed_in
def crate(crate_id):
    cur = db.cursor()
    cur.execute("SELECT * FROM crates WHERE id = ?", (crate_id,))
    return jsonify(cur.fetchone())
"""
            )
        },
        20,
    ),
    (
        "flask-a-dictionary-of-the-module",
        {
            "app.py": in_flask(
                """
CRATES = {}

@app.get("/crates/<crate_id>")
@signed_in
def crate(crate_id):
    return jsonify(CRATES[crate_id])
"""
            )
        },
        21,
    ),
    (
        "flask-identifier-of-the-body",
        {
            "app.py": in_flask(
                """
@app.post("/crates/open")
@signed_in
def crate():
    body = request.get_json()
    return jsonify(Crate.query.get(body["crate_id"]))
"""
            )
        },
        20,
    ),
    (
        "fastapi-session-get",
        {
            "app.py": in_fastapi(
                """
@app.get("/crates/{crate_id}")
def crate(crate_id: int, db: Session = Depends(get_db), member=Depends(current)):
    return db.get(Crate, crate_id)
"""
            )
        },
        18,
    ),
    (
        "django-get-object-or-404",
        {
            "views.py": """
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404
@login_required
def crate(request, pk):
    return render(request, "crate.html", {"crate": get_object_or_404(Crate, pk=pk)})
""",
            "urls.py": """
from django.urls import path
import views
urlpatterns = [path("crates/<int:pk>/", views.crate)]
""",
        },
        6,
    ),
    (
        "drf-model-viewset",
        {
            "views.py": """
from rest_framework.permissions import IsAuthenticated
from rest_framework.viewsets import ReadOnlyModelViewSet
class Crates(ReadOnlyModelViewSet):
    permission_classes = [IsAuthenticated]
    queryset = Crate.objects.all()
""",
            "urls.py": """
from rest_framework.routers import DefaultRouter
from views import Crates
router = DefaultRouter()
router.register("crates", Crates)
urlpatterns = router.urls
""",
        },
        4,
    ),
    (
        "nest-param",
        {
            "crates.ts": """
import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
@Controller('crates')
@UseGuards(AuthGuard('jwt'))
export class CratesController {
  constructor(private readonly crates: Repository<Crate>) {}
  @Get(':id')
  one(@Param('id') id: string) {
    return this.crates.findOneBy({ id });
  }
}
"""
        },
        10,
    ),
]


@pytest.mark.parametrize(
    ("files", "line"), [case[1:] for case in MISSING], ids=[case[0] for case in MISSING]
)
def test_a_record_nobody_compares_with_the_caller_is_reported(
    tmp_path: Path, files: dict[str, str], line: int
) -> None:
    access, candidates = analyse(tmp_path, files)
    found = rules(candidates)
    assert [(rule, where) for rule, _, where in found] == [("object_without_owner_check", line)], (
        access.endpoints
    )
    assert candidates[0].cwe == (639,)


CHECKED: list[tuple[str, dict[str, str]]] = [
    (
        "express-owner-compared",
        {
            "app.js": in_express(
                """app.get('/crates/:id', async (req, res) => {
  const crate = await Crate.findById(req.params.id);
  if (crate.memberId !== req.user.id) return res.sendStatus(404);
  res.json(crate);
});
"""
            )
        },
    ),
    (
        "express-owner-in-the-query",
        {
            "app.js": in_express(
                """app.get('/crates/:id', async (req, res) => {
  const crate = await Crate.findOne({ _id: req.params.id, memberId: req.user.id });
  res.json(crate);
});
"""
            )
        },
    ),
    (
        "express-owner-as-a-bound-value",
        {
            "app.js": in_express(
                """app.get('/crates/:id', async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM crates WHERE id = $1 AND member = $2',
    [req.params.id, req.user.id]);
  res.json(rows[0]);
});
"""
            )
        },
    ),
    (
        "express-predicate-over-a-list",
        {
            "app.js": in_express(
                """app.get('/crates/:id', (req, res) => {
  const crate = crates.find((c) => c.id === req.params.id && c.memberId === req.user.id);
  res.json(crate);
});
"""
            )
        },
    ),
    (
        "express-compared-in-a-promise",
        {
            "app.js": in_express(
                """app.get('/crates/:id', (req, res) => {
  Crate.findById(req.params.id).then((crate) => {
    if (!crate.memberId.equals(req.user.id)) return res.sendStatus(404);
    res.json(crate);
  });
});
"""
            )
        },
    ),
    (
        "express-compared-by-a-middleware",
        {
            "app.js": in_express(
                """async function own(req, res, next) {
  const crate = await Crate.findById(req.params.id);
  if (String(crate.memberId) !== req.user.id) return res.sendStatus(403);
  req.crate = crate;
  next();
}
app.get('/crates/:id', own, async (req, res) => {
  res.json({ crate: req.crate, notes: await Note.find({ crate: req.params.id }) });
});
"""
            )
        },
    ),
    (
        "express-compared-by-a-helper",
        {
            "owners.js": """
exports.mustOwn = (user, thing) => {
  if (thing.memberId !== user.id) throw new Error('no');
};
""",
            "app.js": in_express(
                """const { mustOwn } = require('./owners');
app.get('/crates/:id', async (req, res) => {
  const crate = await Crate.findById(req.params.id);
  mustOwn(req.user, crate);
  res.json(crate);
});
"""
            ),
        },
    ),
    (
        "express-role-of-the-caller",
        {
            "app.js": in_express(
                """const role = (name) => (req, res, next) =>
  req.user.role === name ? next() : res.sendStatus(403);
app.get('/crates/:id', role('admin'), async (req, res) => {
  res.json(await Crate.findById(req.params.id));
});
"""
            )
        },
    ),
    (
        "express-identifier-is-the-caller",
        {
            "app.js": in_express(
                """app.get('/members/:id', async (req, res) => {
  if (req.params.id !== req.user.id) return res.sendStatus(403);
  res.json(await Member.findById(req.params.id));
});
"""
            )
        },
    ),
    (
        "flask-owner-kept-by-the-guard",
        {
            "app.py": in_flask(
                """
@app.get("/crates/<int:crate_id>")
@signed_in
def crate(crate_id):
    cur = db.cursor()
    cur.execute("SELECT * FROM crates WHERE id = ?", (crate_id,))
    row = cur.fetchone()
    if row is None or row["member"] != g.member["id"]:
        abort(404)
    return jsonify(row)
"""
            )
        },
    ),
    (
        "flask-query-chain",
        {
            "app.py": """
from flask import Flask
from flask_login import current_user, login_required
app = Flask(__name__)

@app.get("/crates/<int:crate_id>")
@login_required
def crate(crate_id):
    return Crate.query.filter_by(id=crate_id).filter_by(member=current_user.id).first_or_404()

@app.get("/boxes/<int:box_id>")
@login_required
def box(box_id):
    return current_user.boxes.filter_by(id=box_id).first_or_404()
"""
        },
    ),
    (
        "fastapi-dependency-that-loads-and-checks",
        {
            "app.py": in_fastapi(
                """
def own_crate(crate_id: int, db: Session = Depends(get_db), member=Depends(current)):
    crate = db.get(Crate, crate_id)
    if crate is None or crate.member_id != member.id:
        raise HTTPException(status_code=404)
    return crate

@app.get("/crates/{crate_id}")
def crate(crate=Depends(own_crate)):
    return crate
"""
            )
        },
    ),
    (
        "fastapi-select",
        {
            "app.py": in_fastapi(
                """
@app.get("/crates/{crate_id}")
def crate(crate_id: int, db: Session = Depends(get_db), member=Depends(current)):
    query = select(Crate).where(Crate.id == crate_id, Crate.member_id == member.id)
    return db.scalars(query).one()
"""
            )
        },
    ),
    (
        "drf-queryset-of-the-caller",
        {
            "views.py": """
from rest_framework.permissions import IsAuthenticated
from rest_framework.viewsets import ModelViewSet
class Crates(ModelViewSet):
    permission_classes = [IsAuthenticated]
    def get_queryset(self):
        return Crate.objects.filter(member=self.request.user)
""",
            "urls.py": """
from rest_framework.routers import DefaultRouter
from views import Crates
router = DefaultRouter()
router.register("crates", Crates)
urlpatterns = router.urls
""",
        },
    ),
    (
        "drf-object-permission",
        {
            "views.py": """
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.viewsets import ModelViewSet
class IsMember(BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.member == request.user
class Crates(ModelViewSet):
    permission_classes = [IsAuthenticated, IsMember]
    queryset = Crate.objects.all()
""",
            "urls.py": """
from rest_framework.routers import DefaultRouter
from views import Crates
router = DefaultRouter()
router.register("crates", Crates)
urlpatterns = router.urls
""",
        },
    ),
    (
        "nest-request-user",
        {
            "crates.ts": """
import { Controller, Get, Param, Req, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
@Controller('crates')
@UseGuards(AuthGuard('jwt'))
export class CratesController {
  constructor(private readonly crates: Repository<Crate>) {}
  @Get(':id')
  one(@Param('id') id: string, @Req() req) {
    return this.crates.findOne({ where: { id, memberId: req.user.id } });
  }
}
"""
        },
    ),
    (
        "express-other-party-of-a-transfer",
        {
            "app.js": in_express(
                """app.post('/moves', async (req, res) => {
  const from = await Crate.findById(req.body.fromId);
  if (from.memberId !== req.user.id) return res.sendStatus(404);
  const to = await Crate.findById(req.body.toId);
  res.json(await move(from, to));
});
"""
            )
        },
    ),
]


@pytest.mark.parametrize("files", [case[1] for case in CHECKED], ids=[case[0] for case in CHECKED])
def test_a_record_compared_with_the_caller_is_not_reported(
    tmp_path: Path, files: dict[str, str]
) -> None:
    access, candidates = analyse(tmp_path, files)
    assert rules(candidates) == []
    assert {item.ownership for item in access.endpoints} <= {"checked", "role", "not_applicable"}
    assert {"checked", "role"} & {item.ownership for item in access.endpoints}


def test_a_check_elsewhere_makes_the_missing_one_surer(tmp_path: Path) -> None:
    code = (
        EXPRESS
        + """app.get('/crates/:id', async (req, res) => {
  const crate = await Crate.findById(req.params.id);
  if (crate.memberId !== req.user.id) return res.sendStatus(404);
  res.json(crate);
});
app.get('/crates/:id/label', async (req, res) => {
  res.json((await Crate.findById(req.params.id)).label);
});
"""
    )
    _, candidates = analyse(tmp_path, {"app.js": code})
    assert rules(candidates) == [("object_without_owner_check", "app.js", 16)]
    assert candidates[0].engine_confidence == "high"


def test_without_any_guard_the_record_is_a_point_to_look_at(tmp_path: Path) -> None:
    code = """
const app = require('express')();
app.get('/crates/:id', async (req, res) => res.json(await Crate.findById(req.params.id)));
"""
    _, candidates = analyse(tmp_path, {"app.js": code})
    assert [(c.rule_id, c.kind) for c in candidates] == [
        ("authz.object_without_owner_check", "hotspot")
    ]


TENANCY = """
from typing import Annotated
from fastapi import Depends, HTTPException, Request

class Right:
    read = "read"
    staff_admin = "staff:admin"

def get_session(request: Request):
    with maker() as session:
        session.info["request"] = request
        yield session

def current(request: Request):
    who = lookup_token(request.headers.get("authorization"))
    if who is None:
        raise HTTPException(401)
    request.state.principal = who
    return who

def require(right):
    def inner(principal: Annotated[object, Depends(current)]):
        if not principal.can(right):
            raise HTTPException(403)
        return principal
    return inner

def request_tenant(session):
    request = session.info.get("request")
    if request is None:
        return None
    return getattr(getattr(request.state, "principal", None), "tenant_id", None)

def tenant_of(row):
    return row.tenant_id if getattr(row, "tenant_id", None) else "default"

def visible(session, row):
    tenant = request_tenant(session)
    return tenant is None or tenant_of(row) == tenant
"""
SCOPED = """
import hmac
from typing import Annotated
from fastapi import Depends, FastAPI, HTTPException, Request
from models import Parcel
from tenancy import Right, get_session, require, visible

app = FastAPI()
Db = Annotated[object, Depends(get_session)]
Reader = Depends(require(Right.read))

def parcel_row(session, parcel_id):
    row = session.get(Parcel, parcel_id)
    if row is None{check}:
        raise HTTPException(404)
    return row

@app.get("/parcels/{{parcel_id}}")
def show(parcel_id: str, session: Db, who=Reader):
    return parcel_row(session, parcel_id)

@app.delete("/parcels/{{parcel_id}}/lock")
def unlock(parcel_id: str, session: Db, who=Depends(require(Right.staff_admin))):
    session.delete(session.get(Parcel, parcel_id))

@app.get("/parcels/{{parcel_id}}/events")
def events(parcel_id: str, request: Request, who=Reader):
    with maker() as session:
        session.info["request"] = request
        parcel_row(session, parcel_id)
    return stream(parcel_id)

@app.get("/labels/{{parcel_id}}")
def label(parcel_id: str, sig: str, session: Db):
    row = session.get(Parcel, parcel_id)
    if not hmac.compare_digest(sig, sign(row)):
        raise HTTPException(404)
    return row
"""


@pytest.mark.parametrize(
    ("check", "expected"), [(" or not visible(session, row)", "checked"), ("", "missing")]
)
def test_a_tenant_check_that_finds_the_caller_through_the_session(
    tmp_path: Path, check: str, expected: str
) -> None:
    files = {"tenancy.py": TENANCY, "app.py": SCOPED.format(check=check), "models.py": ""}
    access, _ = analyse(tmp_path, files)
    by_route = {item.path: item.ownership for item in access.endpoints}
    assert by_route == {
        "/parcels/{parcel_id}": expected,
        "/parcels/{parcel_id}/lock": "role",
        "/parcels/{parcel_id}/events": expected,
        "/labels/{parcel_id}": "checked",  # a signed link names its record
    }
