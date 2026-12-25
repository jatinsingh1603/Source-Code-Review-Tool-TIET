"""The caller counts for the owner check when it selects the record, not when it is stored (E17)."""

from pathlib import Path

import pytest

from tests.support.authz_project import analyse, route

EXPRESS = """
const express = require('express');
const app = express();
app.use((req, res, next) => {
  if (!req.session.uid) return res.status(401).end();
  next();
});
"""
FLASK = """
from flask import Flask
from flask_login import current_user, login_required
app = Flask(__name__)
"""


def in_express(root: Path, body: str) -> str:
    code = f"{EXPRESS}app.post('/crates/:id', async (req, res) => {{ {body} }});\n"
    access, _ = analyse(root, {"app.js": code})
    return route(access, "/crates/:id").ownership


def in_flask(root: Path, *body: str) -> str:
    lines = "".join(f"    {line}\n" for line in body)
    route_text = '@app.post("/crates/<int:crate_id>")'
    code = f"{FLASK}{route_text}\n@login_required\ndef crate(crate_id):\n{lines}"
    access, _ = analyse(root, {"app.py": code})
    return route(access, "/crates/<int:crate_id>").ownership


BY_CALLER = "{ seenBy: req.session.uid }"


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (f"await Crate.updateOne({{ _id: req.params.id }}, {BY_CALLER});", "missing"),
        (f"await Crate.findByIdAndUpdate(req.params.id, {BY_CALLER});", "missing"),
        (
            f"await db.crate.update({{ where: {{ id: req.params.id }}, data: {BY_CALLER} }});",
            "missing",
        ),
        (f"await Crate.update({BY_CALLER}, {{ where: {{ id: req.params.id }} }});", "missing"),
        (
            "await db.query('UPDATE crates SET seen_by = $1 WHERE id = $2',"
            " [req.session.uid, req.params.id]);",
            "missing",
        ),
        (
            "await Crate.updateOne({ _id: req.params.id, owner: req.session.uid }, { a: 1 });",
            "checked",
        ),
        (
            "await db.crate.update("
            "{ where: { id: req.params.id, owner: req.session.uid }, data: { a: 1 } });",
            "checked",
        ),
        (
            "await db.query('UPDATE crates SET a = $3 WHERE owner = $1 AND id = $2',"
            " [req.session.uid, req.params.id, req.body.a]);",
            "checked",
        ),
    ],
)
def test_who_is_written_into_a_record_does_not_own_it(
    tmp_path: Path, body: str, expected: str
) -> None:
    assert in_express(tmp_path, f"{body} res.end();") == expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("Crate.objects.filter(id=crate_id).update(seen_by=current_user.id)", "missing"),
        (
            "Crate.objects.filter(id=crate_id, owner=current_user.id).update(a=1)",
            "checked",
        ),
        (
            'db.execute("UPDATE crates SET seen_by = %s WHERE id = %s",'
            " (current_user.id, crate_id))",
            "missing",
        ),
        (
            "db.execute(\"UPDATE crates SET a = '?' WHERE owner = ? AND id = ?\","
            " (current_user.id, crate_id))",
            "checked",
        ),
        (
            'db.execute(text("UPDATE crates SET seen_by = :who WHERE id = :crate"),'
            ' {"who": current_user.id, "crate": crate_id})',
            "missing",
        ),
        (
            'db.execute(text("UPDATE crates SET a = 1 WHERE owner = :who AND id = :crate"),'
            ' {"who": current_user.id, "crate": crate_id})',
            "checked",
        ),
        (
            'db.execute(f"UPDATE crates SET seen_by = {current_user.id} WHERE id = {crate_id}")',
            "missing",
        ),
    ],
)
def test_the_same_in_python(tmp_path: Path, body: str, expected: str) -> None:
    assert in_flask(tmp_path, body, 'return ""') == expected


def test_a_line_in_an_audit_table_is_no_check(tmp_path: Path) -> None:
    """The new row names the caller and the record; the record is still that of anybody."""
    found = in_flask(
        tmp_path,
        'db.execute("INSERT INTO audit (who, crate) VALUES (?, ?)", (current_user.id, crate_id))',
        "return Crate.query.get(crate_id).label",
    )
    assert found == "missing"


def test_parameters_in_a_variable_are_given_the_benefit_of_the_doubt(tmp_path: Path) -> None:
    found = in_flask(
        tmp_path,
        "values = (current_user.id, crate_id)",
        'db.execute("UPDATE crates SET a = 1 WHERE owner = ? AND id = ?", values)',
        'return ""',
    )
    assert found == "checked"


@pytest.mark.parametrize(
    ("then", "expected"),
    [("console.log('somebody else');", "missing"), ("return res.sendStatus(403);", "checked")],
)
def test_a_comparison_that_only_writes_to_a_log_decides_nothing(
    tmp_path: Path, then: str, expected: str
) -> None:
    body = f"""const crate = await Crate.findById(req.params.id);
if (crate.owner !== req.session.uid) {{ {then} }}
res.json(crate);"""
    assert in_express(tmp_path, body) == expected


def test_the_order_of_a_list_says_nothing_about_its_owner(tmp_path: Path) -> None:
    files = {
        "views.py": """
from rest_framework.permissions import IsAuthenticated
from rest_framework.viewsets import ModelViewSet
class Sorted(ModelViewSet):
    permission_classes = [IsAuthenticated]
    def get_queryset(self):
        return Crate.objects.filter(open=True).order_by(self.request.user.locale)
class Owned(ModelViewSet):
    permission_classes = [IsAuthenticated]
    def get_queryset(self):
        return Crate.objects.filter(owner=self.request.user).order_by("id")
""",
        "urls.py": """
from rest_framework.routers import DefaultRouter
import views
router = DefaultRouter()
router.register("sorted", views.Sorted)
router.register("owned", views.Owned)
urlpatterns = router.urls
""",
    }
    access, _ = analyse(tmp_path, files)
    assert route(access, "/sorted/<pk>", "GET").ownership == "missing"
    assert route(access, "/owned/<pk>", "GET").ownership == "checked"
