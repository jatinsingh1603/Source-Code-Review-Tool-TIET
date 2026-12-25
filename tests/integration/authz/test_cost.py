"""What the access-control analysis costs grows with the size of the project (E17)."""

from collections.abc import Callable
from pathlib import Path

import pytest

from codekavach.analysis.authz import decide
from codekavach.analysis.authz.guards import Guards
from codekavach.analysis.authz.model import Judgement, Written
from codekavach.analysis.taint.load import load_project
from tests.support.authz_project import STAGE, analyse
from tests.support.perf import processor_seconds
from tests.support.taint_project import PACK, project_context

HEAD = """const express = require('express');
const {{ gate }} = require('./gate');
const {{ find }} = require('./store{next}');
const router = express.Router();
router.use(gate);
"""
ROUTE = """
router.get('/things{i}/:id', async function show{i}(req, res) {{
  const row = await find(req.params.id);
  if (row.ownerId !== req.user.id) return res.status(403).end();
  res.json(row);
}});
"""
GATE = """
exports.gate = (req, res, next) => {
  if (!req.session.uid) return res.status(401).end();
  req.user = { id: req.session.uid };
  next();
};
"""


def many_files(size: int) -> dict[str, str]:
    routes = "".join(ROUTE.format(i=i) for i in range(4))
    files = {"gate.js": GATE}
    for n in range(size):
        files[f"routes{n}.js"] = HEAD.format(next=n) + routes + "module.exports = router;\n"
        files[f"store{n}.js"] = "exports.find = (id) => db.query('select 1', [id]);\n"
    return files


def one_long_file(size: int) -> dict[str, str]:
    routes = "".join(ROUTE.format(i=i) for i in range(size * 8))
    return {
        "gate.js": GATE,
        "store0.js": "exports.find = (id) => db.query('select 1', [id]);\n",
        "routes.js": HEAD.format(next=0) + routes,
    }


@pytest.mark.parametrize("project", [many_files, one_long_file])
def test_four_times_the_routes_do_not_cost_sixteen_times_the_time(
    tmp_path: Path, project: Callable[[int], dict[str, str]]
) -> None:
    spent = []
    for size in (15, 60):
        root = tmp_path / str(size)
        root.mkdir()
        loaded = load_project(project_context(root, project(size)).for_stage(STAGE))
        assert loaded is not None
        started = processor_seconds()
        found = decide.assess(loaded, tuple(PACK.catalogues))
        spent.append(processor_seconds() - started)
        assert {item.ownership for item in found} == {"checked"}
    assert spent[1] < 9 * spent[0], spent


def test_lists_of_guards_in_one_another_are_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Thirty names in each of twelve lists are not thirty to the power of the depth."""
    asked: list[str] = []
    judge = Guards.judge

    def counted(self: Guards, written: Written, depth: int = 4) -> Judgement | None:
        asked.append(written.name)
        return judge(self, written, depth)

    monkeypatch.setattr(Guards, "judge", counted)
    lists = "".join(f"const a{n} = [{', '.join([f'a{n - 1}'] * 30)}];\n" for n in range(1, 12))
    code = f"""const app = require('express')();
const a0 = [(req, res, next) => (req.user ? next() : res.sendStatus(401))];
{lists}
app.post('/crates', a2, (req, res) => res.end());
app.post('/boxes', a11, (req, res) => res.end());
"""
    access, _ = analyse(tmp_path, {"app.js": code})
    assert access.endpoints[0].protection == "guarded"
    assert 0 < len(asked) < 1_000
