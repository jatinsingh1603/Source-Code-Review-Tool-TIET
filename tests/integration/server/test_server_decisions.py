"""Decisions of the team: proposed, approved by another person, applied to scans (ADR-0047)."""

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from sqlalchemy import inspect, select, text

from codekavach.core.models.gate import DecisionFile
from codekavach.server import audit
from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.engine import upgrade_schema
from codekavach.server.db.models import AuditEvent, FindingRow, TeamDecisionRow, utcnow
from codekavach.server.insights import expire_dismissals
from tests.support.cli import run_cli
from tests.support.decisions_server import APP, CANARY, Server
from tests.support.server import ADMIN_PASSWORD

ONE: dict[str, Any] = {"kind": "finding", "function": None, "function_file": None}


@pytest.fixture
def config(tmp_path: Path) -> ServerConfig:
    return ServerConfig(
        data_dir=tmp_path / "server",
        ui_dir=None,
        workers=1,
        admin_password=ADMIN_PASSWORD,
        force_password_change=False,
        seed=False,
    )


@pytest.fixture
def server(config: ServerConfig) -> Any:
    with TestClient(create_app(config)) as client:
        yield Server(client)


def code(reply: Any) -> tuple[int, str]:
    return reply.status_code, reply.json()["error"]["code"]


def test_a_decision_works_only_after_another_person_approved_it(server: Server) -> None:
    sql = server.findings()[89]["id"]
    made = server.propose(sql)
    assert made.status_code == 201, made.text
    decision = made.json()["id"]
    assert (made.json()["state"], made.json()["hits"]) == ("proposed", 0)

    # A proposal changes nothing.
    assert {cwe: f["gate_mode"] for cwe, f in server.scan().items()} == {89: None, 78: None}

    assert server.answer(decision, "approve", by="developer").status_code == 403
    assert server.answer(decision, "approve", by="viewer").status_code == 403
    approved = server.answer(decision, "approve")
    assert (approved.status_code, approved.json()["state"]) == (200, "approved")
    assert code(server.answer(decision, "approve", by="admin")) == (409, "already_decided")

    found = server.scan()
    # The function was declared for SQL injection only, and both findings are still there.
    assert {cwe: f["gate_mode"] for cwe, f in found.items()} == {89: "comment", 78: None}
    assert {f["status"] for f in found.values()} == {"open"}
    detail = server.call("GET", f"/findings/{found[89]['id']}").json()
    assert detail["gate"]["decision_effect"] == "lowered"
    assert "Proposed" not in detail["gate"]["sentence"] and decision in detail["gate"]["sentence"]
    (listed,) = server.call("GET", f"/decisions?project_id={server.project}").json()
    assert (listed["hits"], listed["decided_by"]) == (1, "auditor")

    withdrawn = server.answer(decision, "withdraw", by="developer")
    assert withdrawn.json()["state"] == "withdrawn"
    assert server.scan()[89]["gate_mode"] is None


def test_nobody_approves_their_own_proposal(server: Server) -> None:
    sql = server.findings()[89]["id"]
    for by in ("auditor", "admin"):
        decision = server.propose(sql, by=by).json()["id"]
        assert code(server.answer(decision, "approve", by=by)) == (403, "self_approval")
        assert code(server.answer(decision, "reject", by=by, comment="no")) == (
            403,
            "self_approval",
        )


def test_an_api_token_cannot_answer_a_proposal(server: Server) -> None:
    decision = server.propose(server.findings()[89]["id"]).json()["id"]
    token = server.call("POST", "/me/tokens", "auditor", json={"name": "script"}).json()["token"]
    server.by["script"] = {"Authorization": f"Bearer {token}"}
    assert code(server.answer(decision, "approve", by="script")) == (403, "sign_in_required")
    assert server.answer(decision, "approve").status_code == 200


def test_an_approved_dismissal_closes_the_finding_until_it_ends(server: Server) -> None:
    sql = server.findings()[89]["id"]
    decision = server.propose(sql, **ONE, reason="wrong_rule").json()["id"]
    assert server.findings()[89]["status"] == "open"
    server.answer(decision, "approve", comment="Agreed")
    detail = server.call("GET", f"/findings/{sql}").json()
    assert detail["status"] == "false_positive"
    assert [event["action"] for event in detail["history"]] == ["proposed", "approved", "status"]
    until = detail["risk_expires_on"]
    # Saying it again does not take the end away, and the next scan keeps both.
    again = {"status": "false_positive", "comment": "still"}
    server.call("PATCH", f"/findings/{sql}", "developer", json=again)
    carried = server.scan()[89]
    assert (carried["status"], carried["risk_expires_on"]) == ("false_positive", until)

    with server.state.db.transaction() as session:
        assert expire_dismissals(session, utcnow().date() + timedelta(days=31)) == 2
    assert server.findings()[89]["status"] == "open"


def test_approval_and_withdrawal_reach_the_scans_made_in_between(server: Server) -> None:
    decision = server.propose(server.findings()[89]["id"], **ONE, reason="wrong_rule").json()["id"]
    server.scan()
    server.answer(decision, "approve")
    assert server.findings()[89]["status"] == "false_positive"
    assert server.scan()[89]["status"] == "false_positive"
    server.answer(decision, "withdraw", by="developer")
    # Otherwise the last scan would hand the dismissal on for ever.
    assert server.findings()[89]["status"] == "open"
    assert server.scan()[89]["status"] == "open"


def test_an_ended_decision_has_no_effect_and_is_listed_as_expired(server: Server) -> None:
    decision = server.propose(server.findings()[89]["id"]).json()["id"]
    server.answer(decision, "approve")
    with server.state.db.transaction() as session:
        row = session.get_one(TeamDecisionRow, decision)
        row.decided_at = utcnow() - timedelta(days=40)
        row.expires_on = utcnow().date() - timedelta(days=1)
    found = server.scan()[89]
    detail = server.call("GET", f"/findings/{found['id']}").json()
    assert (detail["gate"]["mode"], detail["gate"]["decision_effect"]) == ("block", "expired")
    scan = server.call("GET", f"/scans/{server.scan_id}").json()
    assert "decisions_expired" in json.dumps(scan)
    (listed,) = server.call("GET", "/decisions?state=expired").json()
    assert (listed["id"], listed["hits"]) == (decision, 0)
    assert server.call("GET", "/decisions?state=approved").json() == []
    table = server.call("GET", f"/projects/{server.project}/rules").json()["rules"]
    assert [row["expired"] for row in table if row["rule_id"] == listed["finding_rule"]] == [1]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"cwe": 78}, "flaw_type_unknown"),
        ({"function": None}, "decision_invalid"),
        ({"path": "src/**"}, "decision_invalid"),
        ({"function_file": "gone.py"}, "file_unknown"),
        ({"function_file": "../../secret_key"}, "file_unknown"),
        ({"reason": "accepted_risk"}, "reason_does_not_fit"),
        ({"expires_on": "2020-01-01"}, "expiry_in_the_past"),
        ({"expires_on": "2999-01-01"}, "decision_invalid"),
        ({"kind": "rule", "function": None, "function_file": None}, "decision_invalid"),
    ],
)
def test_a_proposal_that_could_not_be_approved_is_refused(
    server: Server, changes: dict[str, Any], expected: str
) -> None:
    assert code(server.propose(server.findings()[89]["id"], **changes)) == (400, expected)


def test_a_decision_about_a_rule_names_it_in_full(server: Server) -> None:
    sql = server.findings()[89]["id"]
    rule = "scanner.of.the.team." + "x" * 150  # longer than the column of the finding
    with server.state.db.transaction() as session:
        row = session.get_one(FindingRow, sql)
        data = json.loads(json.dumps(row.data))
        data["provenance"]["engines"][0]["rule_id"] = rule
        row.data, row.rule_id = data, rule[:128]
    made = server.propose(sql, kind="rule", path="app.py", function=None, function_file=None)
    assert made.json()["rule"] == rule, made.text


def test_a_policy_wants_two_people_for_a_severe_dismissal(
    config: ServerConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(
        'policy_version = 1\norganisation = "Bank"\n\n[findings]\n'
        'approve_dismissals_from = "high"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("CODEKAVACH_ORG_POLICY", str(policy))
    with TestClient(create_app(config)) as client:
        server = Server(client)
        finding = server.findings()[89]["id"]
        patch = {"status": "false_positive", "reason": "wrong_rule"}
        for by in ("developer", "admin"):
            reply = server.call("PATCH", f"/findings/{finding}", by, json=patch)
            assert code(reply) == (409, "approval_required")
        bulk = server.call("POST", "/findings/bulk", json={"ids": [finding], **patch})
        assert code(bulk) == (409, "approval_required")
        # What does not dismiss needs nobody else.
        confirm = {"status": "confirmed"}
        assert server.call("PATCH", f"/findings/{finding}", json=confirm).status_code == 200
        with server.state.db.transaction() as session:
            session.get_one(FindingRow, finding).severity_rank = 1
        assert server.call("PATCH", f"/findings/{finding}", json=patch).status_code == 200
        # A policy that cannot be read lets nobody dismiss anything.
        policy.write_text("policy_version = ", encoding="utf-8")
        server.call("PATCH", f"/findings/{finding}", json={"status": "open"})
        reply = server.call("PATCH", f"/findings/{finding}", json=patch)
        assert code(reply) == (409, "policy_unusable")


def test_the_export_works_on_the_command_line_and_holds_no_words_of_a_reviewer(
    server: Server, tmp_path: Path
) -> None:
    decision = server.propose(server.findings()[89]["id"]).json()["id"]
    path = f"/projects/{server.project}/decisions/export"
    assert server.call("GET", path).json()["decisions"] == []
    server.answer(decision, "approve", comment=f"Yes, {CANARY}")
    text = server.call("GET", path, "viewer").text
    assert CANARY not in text
    assert [d.id for d in DecisionFile.model_validate_json(text).decisions] == [decision]

    (tmp_path / "decisions.json").write_text(text, encoding="utf-8")
    code_dir = tmp_path / "code"
    code_dir.mkdir()
    (code_dir / "app.py").write_text(APP, encoding="utf-8")
    result = run_cli(
        ["--json", "scan", ".", "--no-llm", "--decisions", str(tmp_path / "decisions.json")],
        cwd=code_dir,
        home=tmp_path / "home",
    )
    assert json.loads(result.stdout)["data"]["threshold"]["lowered_by_decision"] == 1


def test_every_step_is_in_the_audit_log(server: Server) -> None:
    sql = server.findings()[89]["id"]
    first, second = (server.propose(sql).json()["id"] for _ in range(2))
    server.answer(first, "approve")
    server.answer(second, "reject", comment="No")
    server.answer(first, "withdraw")
    server.answer(server.propose(sql, by="auditor").json()["id"], "approve")
    audit.flush(server.state.db)
    with server.state.db.transaction() as session:
        assert audit.verify_audit_chain(session)[0]
        events = session.scalars(select(AuditEvent).order_by(AuditEvent.id)).all()
        told = [event for event in events if event.action.startswith("decision.")]
        said = [(event.actor, event.action, event.resource) for event in told]
        assert (told[-1].action, told[-1].outcome) == ("decision.answer", "denied")
        assert CANARY not in json.dumps([event.detail for event in events])
    assert said[:5] == [
        ("developer", "decision.propose", first),
        ("developer", "decision.propose", second),
        ("auditor", "decision.approve", first),
        ("auditor", "decision.reject", second),
        ("auditor", "decision.withdraw", first),
    ]


def test_a_database_of_an_earlier_release_gets_the_table_and_the_column(
    config: ServerConfig,
) -> None:
    with TestClient(create_app(config)) as client:
        server = Server(client)
        sql = server.findings()[89]["id"]
        server.call("PATCH", f"/findings/{sql}", json={"comment": "kept"})
        engine = server.state.db.engine
        with engine.begin() as connection:
            connection.execute(text("DROP TABLE team_decisions"))
            connection.execute(text("ALTER TABLE finding_events DROP COLUMN reason"))
    with TestClient(create_app(config)) as client:
        engine = client.app.state.server.db.engine  # type: ignore[attr-defined]
        assert "team_decisions" in inspect(engine).get_table_names()
        assert "reason" in {c["name"] for c in inspect(engine).get_columns("finding_events")}
        assert upgrade_schema(engine) == []
        # The release before this one writes an event without the column; that must stay possible.
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO finding_events (finding_id, at, actor, action) "
                    "SELECT id, CURRENT_TIMESTAMP, 'old', 'comment' FROM findings LIMIT 1"
                )
            )
            kept = connection.execute(text("SELECT comment, reason FROM finding_events")).all()
    assert ("kept", None) in [tuple(row) for row in kept]


OUTSIDE = (
    "../../../../etc/passwd",
    "/etc/passwd",
    "..%2f..%2fetc%2fpasswd",
    "a\x00b",
    "..",
    ".",
    "~",
)


def test_a_path_in_a_proposal_opens_no_file(server: Server, tmp_path: Path) -> None:
    """``function_file`` names a file of the scanned code; ``path`` is only ever compared."""
    sql = server.findings()[89]["id"]
    secret = tmp_path / "outside.py"
    secret.write_text(CANARY, encoding="utf-8")
    source = next((tmp_path / "server").rglob("app.py")).parent
    (source / "link.py").symlink_to(secret)
    for name in (*OUTSIDE, str(secret), "link.py", "app.py/../link.py", "a" * 1000):
        refused = server.propose(sql, function_file=name, note="")
        assert refused.status_code in {400, 422}, (name, refused.text)
        assert "root:" not in refused.text and CANARY not in refused.text, name
    for name in OUTSIDE:
        rule: dict[str, Any] = {"kind": "rule", "function": None, "function_file": None, "note": ""}
        asked = server.propose(sql, path=name, **rule)
        assert asked.status_code < 500, (name, asked.text)
        assert "root:" not in asked.text, name
    assert server.propose(sql, function_file="app.py").status_code == 201
