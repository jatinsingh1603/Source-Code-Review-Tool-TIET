"""A finding that says something is missing shows the whole function (issue 247, live scan).

The candidates of the route findings are the ones the access-control analysis makes, so the test
fails when the analysis stops naming the handler and the guarded routes, too.
"""

from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models import Candidate, CodeSlice, Language, PrivacyLevel, SliceStrategy
from codekavach.privacy.pseudonymise.linemap import layout_of
from codekavach.privacy.slicing.budget import SliceBudget, estimate
from codekavach.privacy.slicing.select import StrategySelector
from codekavach.privacy.slicing.strategies.wholefile import WholeFileStrategy
from tests.support.authz_project import analyse
from tests.support.kavachbank import FIXTURE_ROOT
from tests.support.slicing import candidate_at, make_index, slice_text

BUDGET = SliceBudget(2048)
FLASK = {
    "api/routes.py": """\
import db
import parcels
from flask import Flask, abort, g, jsonify, request
from gate import signed_in

app = Flask(__name__)


@app.route("/parcels/<parcel_id>")
@signed_in
def show(parcel_id):
    conn = db.connect()
    return jsonify(parcels.find(conn, parcel_id, g.user))


@app.route("/parcels/<parcel_id>/label")
@signed_in
def label(parcel_id):
    conn = db.connect()
    return jsonify(parcels.find(conn, parcel_id, g.user))


@app.route("/parcels/<parcel_id>/cancel", methods=["POST"])
def cancel(parcel_id):
    conn = db.connect()
    parcels.close(conn, parcel_id)
    return jsonify(status="cancelled")
""",
    "api/parcels.py": """\
def find(conn, parcel_id, user):
    row = conn.execute("SELECT * FROM parcels WHERE id = ? AND owner = ?", (parcel_id, user))
    return row.fetchone()


def close(conn, parcel_id):
    conn.execute("UPDATE parcels SET state = 'cancelled' WHERE id = ?", (parcel_id,))
    conn.commit()
""",
    "api/db.py": "import sqlite3\n\n\ndef connect():\n    return sqlite3.connect('parcels.db')\n",
    "api/gate.py": """\
from functools import wraps

from flask import abort, g, session


def signed_in(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if session.get("uid") is None:
            abort(401)
        g.user = session["uid"]
        return view(*args, **kwargs)

    return inner
""",
}
EXPRESS = {
    "app.js": """\
const express = require('express');
const { gate } = require('./gate');
const orders = require('./orders');

const router = express.Router();
router.get('/orders', gate, orders.list);
router.get('/orders/open', gate, (req, res) => {
  res.json(orders.openOnes(req.query.day));
});
router.post('/orders/:id/void', orders.voidOne);
module.exports = router;
""",
    "gate.js": """\
exports.gate = (req, res, next) => (req.session.uid ? next() : res.sendStatus(401));
""",
    "orders.js": """\
const store = require('./store');

function list(req, res) {
  res.json(store.all());
}

function voidOne(req, res) {
  const id = req.params.id;
  store.run('DELETE FROM orders WHERE id = ?', [id]);
  res.sendStatus(204);
}

function openOnes(day) {
  return store.all().filter((order) => order.day === day);
}

module.exports = { list, voidOne, openOnes };
""",
    "store.js": """\
exports.run = (text, values) => values;
exports.all = () => [];
""",
}


def found(root: Path, files: dict[str, str], rule: str) -> Candidate:
    _, candidates = analyse(root, files)
    (only,) = [each for each in candidates if each.rule_id == f"authz.{rule}"]
    return only


def cut(candidate: Candidate, files: dict[str, str], budget: SliceBudget = BUDGET) -> CodeSlice:
    selector = StrategySelector.from_settings(Settings())
    return selector.build(candidate, make_index(files), budget=budget)


def test_a_route_without_a_guard_shows_what_it_does_and_how_others_are_guarded(
    tmp_path: Path,
) -> None:
    slice_ = cut(found(tmp_path, FLASK, "unguarded_sibling"), FLASK)
    text = slice_text(slice_)
    assert slice_.strategy is SliceStrategy.ENCLOSING_FUNCTION
    assert "    parcels.close(conn, parcel_id)\n    return jsonify(status=" in text
    # the decorators and the signature of the guarded routes, and nothing of their bodies
    assert '@app.route("/parcels/<parcel_id>/label")\n@signed_in\ndef label(parcel_id):' in text
    assert "@signed_in\ndef show(parcel_id):" in text and "parcels.find" not in text
    # the callee that changes data is described, although its module is only next to this one
    assert "def close(conn, parcel_id): ..." in text
    (clauses,) = [
        stub.signature.expose().splitlines()[-1]
        for stub in slice_.stubs
        if stub.path == "api/parcels.py"
    ]
    assert "changes_stored_data" in clauses and "reads_stored_data" not in clauses


def test_the_sample_shows_which_account_is_closed_without_a_check(tmp_path: Path) -> None:
    """KB-VULN-008 as the live scan of 24 December 2026 met it, on the files of the sample."""
    root = FIXTURE_ROOT
    files = {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted((root / "services" / "api").glob("*.py"))
    }
    slice_ = cut(found(tmp_path, files, "unguarded_sibling"), files)
    assert "    accounts.close(conn, account_id)\n" in slice_text(slice_)
    (close,) = [stub for stub in slice_.stubs if stub.path == "services/api/accounts.py"]
    assert "changes_stored_data" in close.signature.expose()


def test_the_handler_of_a_route_registered_elsewhere_is_in_the_slice(tmp_path: Path) -> None:
    candidate = found(tmp_path, EXPRESS, "unguarded_sibling")
    assert candidate.primary_location.path == "app.js"
    slice_ = cut(candidate, EXPRESS)
    text = slice_text(slice_)
    assert "store.run('DELETE FROM orders WHERE id = ?', [id]);" in text
    # the route after it is guarded: how it is registered is shown, what it does is not
    assert "router.get('/orders/open', gate, (req, res) => {\n// [...]\n});" in text
    assert "res.json" not in text
    assert "router.get('/orders', gate, orders.list);" in text
    # an unminimised level takes the file of the handler as well
    whole = WholeFileStrategy().build(candidate, make_index(EXPRESS), budget=SliceBudget(9999))
    assert whole.files == ("app.js", "orders.js")


def test_a_handler_the_policy_never_sends_stays_out(tmp_path: Path) -> None:
    candidate = found(tmp_path, EXPRESS, "unguarded_sibling")
    index = make_index(EXPRESS, never_send=lambda path: path == "orders.js")
    slice_ = StrategySelector.from_settings(Settings()).build(candidate, index, budget=BUDGET)
    assert slice_.files == ("app.js",) and "DELETE" not in slice_text(slice_)


def test_the_guarded_routes_go_before_a_line_of_the_handler_does(tmp_path: Path) -> None:
    candidate = found(tmp_path, FLASK, "unguarded_sibling")
    body = "    parcels.close(conn, parcel_id)\n    return jsonify(status="
    full = estimate(slice_text(cut(candidate, FLASK)))
    shown = []
    for tokens in range(full, 40, -10):
        text = slice_text(cut(candidate, FLASK, SliceBudget(tokens)))
        shown.append(("def label" in text, body in text))
    assert shown[0] == (True, True) and (False, True) in shown
    assert (True, False) not in shown


def test_a_signature_at_the_end_of_a_file_does_not_read_as_an_empty_function(
    tmp_path: Path,
) -> None:
    files = dict(FLASK)
    head, first, second, third = files["api/routes.py"].split('@app.route("/parcels')
    route = '@app.route("/parcels'
    files["api/routes.py"] = head + route + third + "\n\n" + route + first + route + second
    slice_ = cut(found(tmp_path, files, "unguarded_sibling"), files)
    lines = [line.text for line in layout_of(slice_, PrivacyLevel.L3).lines]
    assert "def label(parcel_id):\n# [...]\n" in "\n".join(lines)
    assert "def label(parcel_id):\n# [...]\n" in slice_text(slice_)


ENCRYPT = """\
def keep_card(store, card, audit):
    record = make_record(card)
    audit.note("card")
    store.write(record)
"""


@pytest.mark.parametrize("cwe", [306, 311, 312, 347, 352, 434, 20, 770, 614, 295, 329, 862])
def test_every_kind_of_absence_gets_the_whole_function(cwe: int) -> None:
    candidate = candidate_at("app.py", 2, cwe=(cwe,))
    slice_ = cut(candidate, {"app.py": ENCRYPT})
    assert slice_.strategy is SliceStrategy.ENCLOSING_FUNCTION
    assert "store.write(record)" in slice_text(slice_)


@pytest.mark.parametrize("cwe", [89, 78, 327, 502])
def test_a_line_that_does_something_wrong_is_still_cut_to_what_it_depends_on(cwe: int) -> None:
    slice_ = cut(candidate_at("app.py", 2, cwe=(cwe,)), {"app.py": ENCRYPT})
    assert slice_.strategy is SliceStrategy.BACKWARD_SLICE
    assert "store.write(record)" not in slice_text(slice_)


def test_a_module_far_away_is_not_taken_for_a_package_of_the_same_name() -> None:
    files = {
        "api/jobs.py": "import redis\n\n\ndef run(key):\n    return redis.fetch(key)\n",
        "tools/redis.py": "def fetch(key):\n    return key\n",
    }
    index = make_index(files)
    assert index.member_of_import("redis", "fetch", "api/jobs.py") is None
    beside = {**files, "api/redis.py": files["tools/redis.py"]}
    where = make_index(beside).member_of_import("redis", "fetch", "api/jobs.py")
    assert where is not None and where[0] == "api/redis.py"
    assert index.language_of("api/jobs.py") is Language.PYTHON
