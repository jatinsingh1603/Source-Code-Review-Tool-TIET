"""I4: a broken privacy step fails closed, for that candidate only, on the real pipeline.

Each step of ``PrivacyStep`` is made to raise a plain ``RuntimeError`` in a full scan of the
KavachBank fixture on the mock provider. Whatever the step, nothing is sent for a candidate whose
preparation broke, every candidate is still reported from its deterministic evidence, and the
scan still completes. The reverse case is a redactor that returns its input unchanged without
raising: the egress guard has to block it, and the block is in the ledger. That case runs at L1
on a small synthetic repository, because at L2 and L3 the literal shaper hides the secret too.
"""

from pathlib import Path

import pytest

from codekavach.core.models import ScanStatus
from codekavach.core.models.enums import EgressOutcome
from tests.integration.test_privacy_pipeline import (
    copy_fixture,
    failures_of,
    no_sockets,
    run_and_capture,
    vault_passphrase,
)
from tests.support.faults import PrivacyStep, inject_failure

pytestmark = pytest.mark.privacy

__all__ = ["no_sockets", "vault_passphrase"]  # autouse fixtures of the pipeline module

PREPARE_STEPS = [step for step in PrivacyStep if step is not PrivacyStep.GUARD]


@pytest.fixture(scope="module")
def root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return copy_fixture(tmp_path_factory.mktemp("i4-fail-closed"))


@pytest.mark.parametrize("step", PREPARE_STEPS, ids=str)
def test_a_step_that_raises_sends_nothing_and_keeps_every_finding(
    root: Path, monkeypatch: pytest.MonkeyPatch, step: PrivacyStep
) -> None:
    inject_failure(monkeypatch, step, "raise")
    run = run_and_capture(root, home=f"home-i4-{step}")
    assert run.payloads == []
    assert not [r for r in run.ledger if r.outcome is EgressOutcome.SENT]
    assert run.verdicts == []
    assert failures_of(run.outcome, "privacy-prepare")
    assert {f.provenance.candidate_ids[0] for f in run.findings} == {c.id for c in run.candidates}
    assert run.outcome.scan.status in {ScanStatus.COMPLETED, ScanStatus.COMPLETED_WITH_ERRORS}


def test_a_guard_that_raises_sends_nothing_and_keeps_every_finding(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inject_failure(monkeypatch, PrivacyStep.GUARD, "raise")
    run = run_and_capture(root, home="home-i4-guard")
    assert run.payloads  # preparation worked; the guard is the step that broke
    assert not [r for r in run.ledger if r.outcome is EgressOutcome.SENT]
    assert run.verdicts == []
    assert len(run.findings) == len(run.candidates)
    assert run.outcome.scan.status in {ScanStatus.COMPLETED, ScanStatus.COMPLETED_WITH_ERRORS}


SECRET = "AKIA" + "Q7XZ3M9K2P4R8T6W"  # synthetic, AWS access key id shape
SOURCE = """import sqlite3

from flask import request


def lookup():
    conn = sqlite3.connect("ledger.db")
    conn.execute("PRAGMA key = '@KEY@'")
    account = request.args["account"]
    query = "SELECT balance FROM accounts WHERE id = '%s'" % account
    return conn.execute(query).fetchall()
""".replace("@KEY@", SECRET)
L1: dict[str, object] = {"privacy": {"level": "L1"}}


@pytest.fixture
def keyed(tmp_path: Path) -> Path:
    repo = tmp_path / "keyed"
    (repo / ".git").mkdir(parents=True)
    (repo / "app.py").write_text(SOURCE, encoding="utf-8")
    return repo


def test_the_redactor_hides_the_secret_when_it_works(keyed: Path) -> None:
    run = run_and_capture(keyed, home="home-i4-redacted", overrides=L1)
    assert run.payloads
    assert all(SECRET not in payload.text.expose() for payload in run.payloads)
    assert [r for r in run.ledger if r.outcome is EgressOutcome.SENT]


def test_a_redactor_that_redacts_nothing_is_caught_by_the_guard(
    keyed: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inject_failure(monkeypatch, PrivacyStep.REDACTION, "passthrough")
    run = run_and_capture(keyed, home="home-i4-passthrough", overrides=L1)
    assert any(SECRET in payload.text.expose() for payload in run.payloads)
    assert not [r for r in run.ledger if r.outcome is EgressOutcome.SENT]
    blocked = [r for r in run.ledger if r.outcome is EgressOutcome.BLOCKED]
    assert {r.block_code for r in blocked} == {"residual_secret"}
    assert run.verdicts == []
    assert len(run.findings) == len(run.candidates) > 0


def test_an_unknown_step_fails_loudly(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="unknown privacy step"):
        inject_failure(monkeypatch, "transport", "raise")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="passthrough"):
        inject_failure(monkeypatch, PrivacyStep.VAULT_WRITE, "passthrough")
