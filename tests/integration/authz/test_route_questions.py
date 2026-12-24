"""The model is asked about routes with an unclear guard, in stand-ins and only on request (E17)."""

import json
import re
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.coverage import coverage_notes
from codekavach.core.models.access import AccessMap, AskedRoutes
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.models.discovery import DiscoveryResults
from codekavach.core.models.egress import EgressRecord
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.models.finding import Finding
from codekavach.core.models.summary import ScanSummary
from codekavach.core.pipeline import keys
from codekavach.llm.schema.tasks import AuthzMapEntry
from codekavach.report.model.build import build_report_document, summarise_ledger
from codekavach.report.render.html import render_html
from tests.support.context_scan import (
    STAGES,
    ContextScan,
    ScriptedProvider,
    scan_with,
    verdict,
    write_project,
)
from tests.support.hostile import commit_files, git, has_git, make_repo

WITH_MAP = (*STAGES[:3], "analyse-authz", *STAGES[3:])
GATES = """\
from functools import wraps
from flask import abort, session


def require_forester(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "forester" not in session:
            abort(401)
        return view(*args, **kwargs)
    return inner


def ranger_login_required(view):
    return view
"""
WEB = """\
from flask import Flask
from partnerkit import badge_permission
from gates import require_forester, ranger_login_required

app = Flask(__name__)


@app.get("/orchard/ledger")
@require_forester
def orchard_ledger():
    return "[]"


@app.post("/orchard/<int:tree_number>/fell")
@ranger_login_required
def fell_tree(tree_number):
    return "felled"


@app.get("/orchard/<int:tree_number>")
@badge_permission
def tree_card(tree_number):
    return "card"


@app.post("/orchard/graft")
def graft_branch():
    return "grafted"
"""
SMALL = """\
from flask import Blueprint

{name} = Blueprint("{name}", __name__)


@{name}.post("/{name}/purge")
def purge_{name}():
    return "gone"
"""
PROJECT = {
    "gates.py": GATES,
    "web.py": WEB,
    "sealed/cellar.py": SMALL.format(name="cellar"),
    "kept/larder.py": SMALL.format(name="larder"),
    "facts/pantry.py": SMALL.format(name="pantry"),
}
OWN_WORDS = re.compile(
    r"orchard|ledger|fell|tree|graft|forester|ranger|badge|partnerkit|cellar|larder|pantry"
    r"|purge|gates|web\.py",
    re.IGNORECASE,
)
SENT = EgressOutcome.SENT


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return write_project(tmp_path, PROJECT)


def chosen(*tasks: str, **llm: Any) -> dict[str, Any]:
    return {
        "llm": {"tasks": ["triage", *tasks], "verify": "off", **llm},
        "privacy": {
            "never_send": ["sealed/**"],
            "paths": [
                {"pattern": "kept/**", "level": "L0"},
                {"pattern": "facts/**", "level": "L4"},
            ],
        },
    }


def is_table(prompt: str) -> bool:
    return '"with_verified_guard"' in prompt


def model(prompt: str) -> dict[str, Any]:
    """Suspects every row of a table, and one that is not in it."""
    if not is_table(prompt):
        return verdict(False, confidence="high", cited=[1])
    rows = re.findall(r'"route":"(route_\d+)"', prompt)
    return {
        "analysis": "The rows have no guard that was verified.",
        "findings": [
            {"route_token": token, "missing_guard": True, "broken_object_level": False,
             "cwe": [862], "confidence": "medium", "cited_lines": [2]}
            for token in [*rows, "route_99"]
        ][:5],
    }  # fmt: skip


def scan(monkeypatch: pytest.MonkeyPatch, root: Path, overrides: dict[str, Any]) -> ContextScan:
    provider = ScriptedProvider(script=(model,))
    return scan_with(monkeypatch, root, provider, overrides, stages=WITH_MAP)


def tables(done: ContextScan) -> dict[str, EgressRecord]:
    """The ledger entries of the requests about routes, by payload text."""
    reader = done.reader
    found = {}
    for record in done.ledger(SENT):
        text = reader.payload_text(record.payload_hash)
        assert text is not None
        if '"route":"route_1"' in text.expose():
            found[text.expose()] = record
    return found


def test_a_router_is_shown_as_stand_ins_and_nothing_of_the_project_is_in_the_request(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    done = scan(monkeypatch, root, chosen("authz"))
    sent = tables(done)
    assert len(sent) == 2  # web.py and facts/pantry.py; sealed/ and kept/ are withheld
    first = next(text for text in sent if '"routes":4' in text)
    head, *rows = [json.loads(line) for line in first.splitlines()]
    assert head == {
        "framework": "flask", "routes": 4, "with_verified_guard": 1, "public": 0, "shown": 3,
    }  # fmt: skip
    entries = [AuthzMapEntry.model_validate(row) for row in rows]
    assert [(e.route, e.method, e.guards, e.resource_param) for e in entries] == [
        ("route_1", "POST", ("guard_1:decorator:never_refuses",), "param_1"),
        ("route_2", "GET", ("guard_2:decorator:code_not_in_project",), "param_1"),
        ("route_3", "POST", (), None),
    ]
    for text, record in sent.items():
        assert not OWN_WORDS.search(text)
        assert record.level.value == "L4" and record.policy_hash is not None
    # what else left for the findings of the same scan holds no name of a route or guard either
    assert not any(OWN_WORDS.search(text) for text in done.texts())
    assert done.reader.verify_chain().ok


def test_an_answer_is_a_suggestion_until_the_analysis_found_the_same(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    done = scan(monkeypatch, root, chosen("authz"))
    results = done.store.get(keys.DISCOVERY, DiscoveryResults)
    by_title = {item.title.partition(" reaches")[0]: item for item in results.issues}
    assert {title: item.verification for title, item in by_title.items()} == {
        "POST /orchard/<int:tree_number>/fell": "confirmed",  # its code was read: it never refuses
        "GET /orchard/<int:tree_number>": "not_confirmed",  # the code of the badge is elsewhere
        "POST /orchard/graft": "confirmed",
        "POST /pantry/purge": "confirmed",
    }
    assert results.dropped == 2  # the row that no table has, once per router
    graft = by_title["POST /orchard/graft"]
    assert (graft.location.path, graft.location.start_line, graft.task) == ("web.py", 27, "authz")
    assert graft.ledger_seq in {record.seq for record in tables(done).values()}

    findings = done.store.get_list(keys.FINDINGS, Finding)
    assert not any("reaches its handler" in finding.title for finding in findings)
    ledger = summarise_ledger(done.outcome.state_dir, done.scan_id, settings=done.settings)
    summary = done.store.get(keys.SCAN_SUMMARY, ScanSummary)
    assert (summary.routers_planned, summary.routers_reviewed) == (2, 2)
    assert summary.discovery_planned is None and summary.discovered_by_model == 4
    assert "unclear routes of 2 router(s), in stand-ins, and 2 were" in " ".join(
        coverage_notes(summary, done.settings)
    )
    page = render_html(
        build_report_document(done.outcome.scan, findings, done.settings, ledger_summary=ledger)
    )
    assert "model-suggested, and the access-control analysis found the same" in page
    assert "Routers asked about as a table of stand-ins" in page


def test_without_the_task_nothing_about_routes_is_sent_and_nothing_else_changes(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    plain = scan(monkeypatch, root, chosen())
    assert plain.store.get(keys.AUTHZ_MAP, AccessMap).endpoints and not tables(plain)
    assert plain.store.get_list(keys.AUTHZ_ASKED, AskedRoutes) == []
    assert plain.store.get(keys.SCAN_SUMMARY, ScanSummary).routers_planned is None
    names = {name for name, _ in plain.store.get(keys.DISCLOSURE, DisclosureRows).rows}
    assert not names & {"route_maps", "route_map_routes"}

    asked = scan(monkeypatch, root, chosen("authz"))
    own = {record.payload_hash for record in tables(asked).values()}
    rest = [record.payload_hash for record in asked.ledger(SENT) if record.payload_hash not in own]
    # the authz task also asks about each access-control finding, over the payload that is sent
    # anyway: no payload is new, only the tables are
    assert set(rest) == {record.payload_hash for record in plain.ledger(SENT)}


@pytest.mark.parametrize(
    ("llm", "expected"),
    [
        ({"authz_groups": 1}, 1),
        ({"authz_groups": 0}, 0),
        ({"task_shares": {"authz": 0.0}}, 0),
        ({"enabled": False}, 0),
    ],
)
def test_the_number_of_routers_keeps_to_its_limits(
    monkeypatch: pytest.MonkeyPatch, root: Path, llm: dict[str, Any], expected: int
) -> None:
    done = scan(monkeypatch, root, chosen("authz", **llm))
    assert len(tables(done)) == expected
    if expected:  # the router with the most open routes comes first
        assert '"routes":4' in next(iter(tables(done)))


@pytest.mark.skipif(not has_git(), reason="git is not installed")
def test_a_change_scan_asks_only_about_routes_the_change_can_have_touched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = make_repo(tmp_path / "repo", {".gitignore": ".codekavach/\n", **PROJECT})
    git(root, "tag", "base")
    pantry = SMALL.format(name="pantry").replace("gone", "all gone")
    commit_files(root, {"facts/pantry.py": pantry}, "change")
    provider = ScriptedProvider(script=(model,))
    done = scan_with(
        monkeypatch, root, provider, chosen("authz"),
        stages=WITH_MAP, ingest_options={"diff_since": "base"},
    )  # fmt: skip
    (asked,) = done.store.get_list(keys.AUTHZ_ASKED, AskedRoutes)
    assert asked.files == ("facts/pantry.py",) and len(tables(done)) == 1
    assert len(done.store.get(keys.AUTHZ_MAP, AccessMap).endpoints) == 7  # the map is whole


def test_the_mock_provider_answers_about_a_table(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    from codekavach.llm.providers.mock import MockProvider  # noqa: PLC0415

    done = scan_with(monkeypatch, root, MockProvider(), chosen("authz"), stages=WITH_MAP)
    results = done.store.get(keys.DISCOVERY, DiscoveryResults)
    assert {item.task for item in results.issues} == {"authz"} and len(results.issues) == 2
