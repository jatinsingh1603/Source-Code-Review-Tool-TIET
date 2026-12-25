"""The access-control stage in a scan: its settings, its input from the taint stage, its cost."""

import time
from pathlib import Path

import pytest

from codekavach.analysis.taint import load
from codekavach.analysis.taint.stage import AnalyseTaintStage
from codekavach.config import Settings
from codekavach.core.pipeline import keys
from tests.support.authz_project import STAGE, analyse, route, rules, run
from tests.support.kavachbank import FIXTURE_ROOT, load_manifest, load_negative_controls
from tests.support.taint_project import LANGUAGES, PACK, project_context

SHOP = FIXTURE_ROOT.parent / "shopfront"
CODE = {
    "app.js": """
const app = require('express')();
const gate = (req, res, next) => (req.session.uid ? next() : res.sendStatus(401));
app.get('/crates', gate, (req, res) => res.json([]));
app.post('/crates', gate, (req, res) => res.end());
app.post('/quotes', (req, res) => res.end());
"""
}


def sources(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*"))
        if path.suffix in LANGUAGES and "cassettes" not in path.parts
    }


def test_the_operator_can_list_a_route_as_public(tmp_path: Path) -> None:
    listed = Settings.model_validate({"analysis": {"authz": {"public_routes": ["POST /quo*"]}}})
    access, candidates = analyse(tmp_path, CODE, settings=listed)
    assert (route(access, "/quotes").protection, candidates) == ("public", [])
    assert route(access, "/quotes").note == "listed by the operator"
    other = Settings.model_validate({"analysis": {"authz": {"public_routes": ["GET /quotes"]}}})
    _, candidates = analyse(tmp_path, CODE, settings=other)
    assert rules(candidates) == [("unguarded_sibling", "app.js", 6)]


def test_switched_off_it_publishes_an_empty_map(tmp_path: Path) -> None:
    off = Settings.model_validate({"engines": {"native": {"authz": False}}})
    access, candidates = analyse(tmp_path, CODE, settings=off)
    assert (access.endpoints, candidates) == ((), [])


def test_the_project_of_the_taint_stage_is_used_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = project_context(tmp_path, CODE)
    AnalyseTaintStage(packs=[PACK]).run(ctx)

    def refuse(*args: object) -> None:
        raise AssertionError("the project was lowered twice")

    monkeypatch.setattr(load, "_load", refuse)
    _, candidates = run(ctx.for_stage(STAGE))
    assert rules(candidates) == [("unguarded_sibling", "app.js", 6)]


def test_the_map_is_raw_client_data() -> None:
    assert keys.AUTHZ_MAP in keys.RAW_CODE_KEYS


def test_a_route_of_another_language_is_not_judged(tmp_path: Path) -> None:
    code = """package shop;
import org.springframework.web.bind.annotation.*;
@RestController
public class Crates {
  @PostMapping("/crates")
  public String add(@RequestBody String body) { return body; }
}
"""
    access, candidates = analyse(tmp_path, {"Crates.java": code})
    assert (access.endpoints, candidates) == ((), [])


def test_the_planted_flaws_are_found_and_the_safe_twins_are_quiet(tmp_path: Path) -> None:
    _, candidates = analyse(tmp_path, sources(FIXTURE_ROOT))
    places = {(c.primary_location.path, c.primary_location.start_line, *c.cwe) for c in candidates}
    planted = {
        (item.file, item.line, item.cwe)
        for item in load_manifest().planted_vulnerabilities
        if item.cwe in {639, 862}
    }
    assert len(planted) == 2
    assert planted <= places
    safe = {(item.file, item.line) for item in load_negative_controls()}
    assert not safe & {(path, line) for path, line, _ in places}


def test_a_shop_is_read_like_a_bank(tmp_path: Path) -> None:
    """Nothing in the analysis knows the vocabulary of one trade."""
    access, candidates = analyse(tmp_path, sources(SHOP))
    assert access.endpoints
    assert [c.kind for c in candidates] == ["hotspot"]
    assert candidates[0].rule_id == "authz.unguarded_state_change"


def test_the_order_of_the_files_changes_nothing(tmp_path: Path) -> None:
    files = sources(FIXTURE_ROOT)
    first = analyse(tmp_path / "a", files)
    second = analyse(tmp_path / "b", dict(reversed(files.items())))
    assert first[0] == second[0]
    assert [c.fingerprint for c in first[1]] == [c.fingerprint for c in second[1]]


def _many(count: int) -> dict[str, str]:
    head = """
const express = require('express');
const { gate } = require('./gate');
const router = express.Router();
router.use(gate);
"""
    each = """
router.get('/part{n}/:id', async (req, res) => {{
  const part = await load{n}(req.params.id);
  if (part.owner !== req.user.id) return res.sendStatus(404);
  res.json(part);
}});
async function load{n}(id) {{ return Part{n}.findById(id); }}
"""
    files = {
        f"parts{at}.js": head
        + "".join(each.format(n=at * 20 + n) for n in range(20))
        + "module.exports = router;\n"
        for at in range(count)
    }
    files["gate.js"] = """
exports.gate = (req, res, next) => {
  if (!req.session.uid) return res.sendStatus(401);
  req.user = { id: req.session.uid };
  next();
};
"""
    mounts = "".join(f"app.use('/p{at}', require('./parts{at}'));\n" for at in range(count))
    files["app.js"] = f"const app = require('express')();\n{mounts}"
    return files


def test_the_cost_grows_with_the_number_of_functions(tmp_path: Path) -> None:
    """Four times the routes take about four times as long, not sixteen."""

    def seconds(count: int) -> float:
        ctx = project_context(tmp_path / str(count), _many(count))
        AnalyseTaintStage(packs=[PACK]).run(ctx)
        start = time.process_time()
        access, candidates = run(ctx.for_stage(STAGE))
        spent = time.process_time() - start
        assert len(access.endpoints) == 20 * count
        assert {item.ownership for item in access.endpoints} == {"checked"}
        assert candidates == []
        return spent

    seconds(1)
    assert seconds(16) < 9 * max(seconds(4), 0.02)


def test_a_row_names_every_file_it_was_read_from(tmp_path: Path) -> None:
    """Policy speaks for all of them: where a guard is mounted and where the record is found."""
    files = {
        "app.js": """
const express = require('express');
const { gate } = require('./gate');
const app = express();
app.use(gate);
app.use('/crates', require('./routes'));
""",
        "gate.js": """
exports.gate = (req, res, next) => {
  if (!req.session.uid) return res.status(401).end();
  next();
};
""",
        "routes.js": """
const router = require('express').Router();
const { load } = require('./service');
router.get('/:id', async (req, res) => { res.json(await load(req.params.id)); });
module.exports = router;
""",
        "service.js": """
const { Crate } = require('./models');
exports.load = (id) => Crate.findById(id);
""",
        "models.js": "exports.Crate = require('mongoose').model('Crate');\n",
        "other.js": "exports.unused = 1;\n",
    }
    access, _ = analyse(tmp_path, files)
    (endpoint,) = access.endpoints
    assert endpoint.ownership == "missing"
    assert endpoint.files == ("app.js", "gate.js", "routes.js", "service.js")
