"""Discovery: the model looks where no rule fired, through the same privacy pipeline (#247)."""

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.coverage import coverage_notes
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.models.discovery import DiscoveryResults
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.models.finding import Finding
from codekavach.core.models.summary import ScanSummary
from codekavach.core.pipeline import keys
from codekavach.privacy.egress.transport import Transport
from codekavach.report.model.build import build_report_document, summarise_ledger
from codekavach.report.render.html import render_html
from codekavach.report.render.markdown import build_markdown
from tests.support.context_scan import (
    CANARY_KEY,
    STAGES,
    ContextScan,
    RemoteScriptedProvider,
    ScriptedProvider,
    code_of,
    scan_with,
    verdict,
    write_project,
)

SENT = EgressOutcome.SENT
WITH_TAINT = (*STAGES[:3], "analyse-taint", *STAGES[3:])
# ``move_points`` lets a caller send a negative number of points: a flaw of the business rule that
# no pattern and no data flow shows (the query is bound correctly).
PROJECT: dict[str, str] = {
    "app/__init__.py": "",
    "app/web.py": """\
from flask import Flask, request

from app.vault_store import unseal

app = Flask(__name__)
partner = "PARTNER"


@app.route("/points/move")
def move_points(cursor):
    amount = int(request.args["amount"])
    cursor.execute("UPDATE loyalty SET points = points - ?", (amount,))
    note_movement(cursor, amount)
    return "moved"


def note_movement(cursor, amount):
    cursor.execute("INSERT INTO movements VALUES (?)", (amount,))


def forgotten_cleanup(cursor):
    cursor.execute("DELETE FROM movements")


@app.route("/search")
def search(cursor):
    cursor.execute("SELECT name FROM people WHERE name = '" + request.args["q"] + "'")
    return "found"


@app.route("/unlock")
def unlock(cursor):
    return unseal(cursor, request.args["box"])
""".replace("PARTNER", CANARY_KEY),
    "app/vault_store.py": """\
def unseal(cursor, box):
    cursor.execute("SELECT phrase FROM boxes WHERE box = ?", (box,))
    return cursor.fetchone()
""",
}


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return write_project(tmp_path, PROJECT)


def overrides(*, discover: bool = True, egress: Any = None, **llm: Any) -> dict[str, Any]:
    tasks = ["triage", "discover"] if discover else ["triage"]
    privacy = {"never_send": ["app/vault_store.py"], **({"egress": egress} if egress else {})}
    return {"llm": {"tasks": tasks, "verify": "off", **llm}, "privacy": privacy}


def shown(prompt: str) -> str:
    """The payload in ``prompt``, without the delimiter that is random in every request."""
    return code_of(prompt).rpartition("=====CK-")[0].rstrip()


def is_discover(prompt: str) -> bool:
    return "find security hotspots" in prompt


def is_check(prompt: str) -> bool:
    return "a check of one suspected issue" in prompt


def model(prompt: str) -> dict[str, Any]:
    """Suggests the missing bound of the points update, and stands by it when asked."""
    code = code_of(prompt)
    if is_discover(prompt):
        lines = code.splitlines()
        update = next((n for n, text in enumerate(lines, 1) if "UPDATE" in text), None)
        spots = [] if update is None else [
            {"line": update, "cwe": 1284, "title": "The amount may be negative",
             "reason": "Nothing checks the lower bound of the amount."},
            {"line": 9000, "cwe": 22, "title": "Not in the code", "reason": "Invented."},
        ]  # fmt: skip
        return {"analysis": "The amount comes from the request.", "hotspots": spots}
    return verdict(True, confidence="high", cited=[1])


def scan(
    monkeypatch: pytest.MonkeyPatch, root: Path, provider: Any, chosen: dict[str, Any]
) -> ContextScan:
    return scan_with(monkeypatch, root, provider, chosen, stages=WITH_TAINT)


def discovery_of(done: ContextScan) -> DiscoveryResults:
    return done.store.get(keys.DISCOVERY, DiscoveryResults)


def rows_of(done: ContextScan) -> dict[str, str]:
    return dict(done.store.get(keys.DISCLOSED, DisclosureRows).rows)


def test_a_flaw_no_rule_catches_is_suggested_checked_and_kept_out_of_the_findings(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    provider = ScriptedProvider(script=[model])
    done = scan(monkeypatch, root, provider, overrides())
    found = discovery_of(done)
    (issue,) = found.issues
    assert (issue.location.path, issue.cwe, issue.verification) == ("app/web.py", 1284, "confirmed")
    source = PROJECT["app/web.py"].splitlines()
    assert "UPDATE loyalty" in source[issue.location.start_line - 1]
    # no rule reports it, and the suggestion is not a finding
    findings = done.store.get_list(keys.FINDINGS, Finding)
    assert all("UPDATE" not in source[f.locations[0].start_line - 1] for f in findings)
    summary = done.store.get(keys.SCAN_SUMMARY, ScanSummary)
    assert summary.discovered_by_model == 1 and summary.findings_total == len(findings)
    assert summary.candidates_total == len(findings) >= summary.candidates_reviewed_by_llm
    # the discover task was asked directly, then one question about the issue, over one payload
    looks = [p for p in provider.prompts if is_discover(p) and "UPDATE" in p]
    checks = [p for p in provider.prompts if is_check(p)]
    assert len(looks) == len(checks) == 1 and shown(looks[0]) == shown(checks[0])
    assert "CWE-1284 at line" in checks[0]
    # every request is in the ledger, and the chain holds
    assert len(done.ledger(SENT)) == len(provider.prompts) and done.reader.verify_chain().ok
    assert issue.ledger_seq in {entry.seq for entry in done.ledger(SENT)}


def test_only_reachable_uncovered_functions_that_may_be_sent_are_planned(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    done = scan(monkeypatch, root, ScriptedProvider(script=[model]), overrides())
    text = PROJECT["app/web.py"].splitlines()
    planned = done.store.get_list(keys.DISCOVERY_PLAN, Candidate)
    lines = [text[c.locations[0].start_line - 1] for c in planned]
    assert all(c.locations[0].path == "app/web.py" for c in planned)  # never_send is not planned
    assert any("UPDATE" in line for line in lines) and any("INSERT" in line for line in lines)
    assert not any("DELETE" in line for line in lines)  # nothing calls it from outside
    assert not any("SELECT name" in line for line in lines)  # a finding covers that function
    sent = "\n".join(done.texts())
    assert "DELETE" not in sent and "phrase" not in sent
    for name in ("move_points", "note_movement", "loyalty_", CANARY_KEY):
        assert name not in sent


def test_the_disclosure_of_discovery_is_counted_apart(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    provider = ScriptedProvider(script=[model])
    rows = rows_of(scan(monkeypatch, root, provider, overrides()))
    planned = int(rows["discovery_planned"])
    assert planned == int(rows["discovery_slices"]) == 3  # two with a call, and /unlock itself
    assert 0 < int(rows["discovery_lines"]) < int(rows["lines_disclosed"])
    assert int(rows["discovery_tokens"]) < int(rows["tokens_estimated"])


def test_a_scan_without_discovery_sends_what_it_always_sent(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    plain = ScriptedProvider(script=[model])
    without = scan(monkeypatch, root, plain, overrides(discover=False))
    beside = ScriptedProvider(script=[model])
    with_it = scan(monkeypatch, root, beside, overrides())
    assert not any(is_discover(p) or is_check(p) for p in plain.prompts)
    # the findings are asked about first and with the same payloads
    first = [shown(p) for p in beside.prompts[: len(plain.prompts)]]
    assert first == [shown(p) for p in plain.prompts]
    assert not any(name.startswith("discovery") for name in rows_of(without))
    assert without.store.get_list(keys.DISCOVERY_PLAN, Candidate) == []
    summary = without.store.get(keys.SCAN_SUMMARY, ScanSummary)
    assert summary.discovery_planned is None
    assert "Discovery" not in " ".join(coverage_notes(summary, None))
    assert "Discovery asked the model about 3 functions" in " ".join(
        coverage_notes(with_it.store.get(keys.SCAN_SUMMARY, ScanSummary), None)
    )


def test_the_limits_hold(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    provider = ScriptedProvider(script=[model])
    done = scan(monkeypatch, root, provider, overrides(discovery_limit=1, discovery_verify=False))
    assert sum(map(is_discover, provider.prompts)) == 1
    assert not any(is_check(p) for p in provider.prompts)
    (planned,) = done.store.get_list(keys.DISCOVERY_PLAN, Candidate)
    assert planned.rule_id == "discovery.database"
    assert discovery_of(done).issues[0].verification == "not_checked"

    share = overrides(task_shares={"discover": 0.0})
    provider = ScriptedProvider(script=[model])
    assert discovery_of(scan(monkeypatch, root, provider, share)).planned == 0
    assert not any(is_discover(p) for p in provider.prompts)


def test_the_exposure_budget_stops_discovery_and_not_the_findings(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    provider = ScriptedProvider(script=[model])
    plain = scan(monkeypatch, root, provider, overrides(discover=False))
    used = float(rows_of(plain)["repository_fraction_pct"])
    tight = overrides(egress={"aggregation_budget_pct": used + 2, "aggregation_unit": "line"})
    provider = ScriptedProvider(script=[model])
    done = scan(monkeypatch, root, provider, tight)
    rows = rows_of(done)
    assert rows["discovery_planned"] == rows["discovery_not_prepared"] == "3"
    assert rows["discovery_slices"] == "0" and rows["budget_blocked"] == "0"
    assert not any(is_discover(p) for p in provider.prompts)
    assert done.texts() == plain.texts()


def test_the_request_budget_is_met_by_discovery_first(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    provider = RemoteScriptedProvider(script=[model])
    monkeypatch.setattr(Transport, "send", provider.send)
    reviewed = 1  # /search is the one code finding that has a slice
    done = scan(
        monkeypatch, root, provider, overrides(budget={"max_requests": reviewed}, cache=False)
    )
    assert len(done.ledger(SENT)) == reviewed and not is_discover(provider.prompts[0])
    found = discovery_of(done)
    assert (found.planned, found.reviewed, found.issues) == (3, 0, ())
    # a look that was not made is no gap in what is known about a finding
    failed = done.store.get_json(keys.ITEM_FAILURES) if done.store.has(keys.ITEM_FAILURES) else []
    assert isinstance(failed, list)
    assert not any(isinstance(item, dict) and item["stage"] == "llm-review" for item in failed)


def test_a_suggestion_the_model_does_not_stand_by_says_so(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    def fickle(prompt: str) -> dict[str, Any]:
        return verdict(False, confidence="high", cited=[1]) if is_check(prompt) else model(prompt)

    done = scan(monkeypatch, root, ScriptedProvider(script=[fickle]), overrides())
    (issue,) = discovery_of(done).issues
    assert issue.verification == "not_confirmed"


def test_the_reports_list_the_suggestion_apart_and_unconfirmed(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    done = scan(monkeypatch, root, ScriptedProvider(script=[model]), overrides())
    findings = done.store.get_list(keys.FINDINGS, Finding)
    ledger = summarise_ledger(done.outcome.state_dir, done.scan_id, done.settings)
    document = build_report_document(done.outcome.scan, findings, done.settings, ledger)
    (item,) = document.discoveries
    assert (item.near, item.title) == ("", "The amount may be negative")
    said = "model-suggested, verified by a second question to the model"
    for page in (build_markdown(document), render_html(document)):
        assert "Issues suggested by the model (unconfirmed)" in page
        assert item.title in page and said in page
    assert len(document.views) == len(findings)
    assert any(row[0] == "app/**" for row in ledger.level_groups)


def test_nothing_is_planned_when_the_model_is_off(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> None:
    provider = ScriptedProvider(script=[model])
    done = scan(monkeypatch, root, provider, overrides(enabled=False))
    assert provider.prompts == [] and not done.store.has(keys.DISCOVERY_PLAN)
    assert done.store.get(keys.SCAN_SUMMARY, ScanSummary).discovery_planned is None
