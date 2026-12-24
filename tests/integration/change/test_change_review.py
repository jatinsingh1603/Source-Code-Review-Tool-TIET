"""What a model is asked about in the scan of a change (#240, ADR-0029, ADR-0030).

The findings the change introduced or exposed are reviewed, and nothing else is: not the findings
the base has too, not the ones that a suppression or the baseline settles, and nothing of the base
itself. The model is scripted; every stage, the vault and the ledger are the shipped ones.
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models import Candidate, ChangeState, Finding
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.notices import NOT_REVIEWED
from codekavach.core.pipeline import keys
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.usage import read_notices
from tests.support.context_scan import (
    STAGES,
    ContextScan,
    ScriptedProvider,
    scan_with,
    settings_overrides,
    verdict,
)
from tests.support.hostile import commit_files, git, has_git, make_repo

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")

ALL = (*STAGES[:3], "analyse-taint", "analyse-base", *STAGES[3:])
QUERY = """import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/{name}")
def {name}_page():
    wanted = request.args.get("key")
    con = sqlite3.connect("x.db")
    return str(con.execute("SELECT * FROM {name} WHERE id = '" + wanted + "'").fetchall())
"""
# A number needs no quotes, so the conversion of the helper is all that protects this one.
CALLER = (
    QUERY.replace(", request\n", ", request\n\nfrom helper import clean\n")
    .replace('= request.args.get("key")', '= clean(request.args.get("key"))')
    .replace("""= '" + wanted + "'")""", '= " + wanted)')
)
SAFE = "def clean(value):\n    return int(value)\n"
UNSAFE = "def clean(value):\n    return value\n"


def query(name: str) -> str:
    return QUERY.replace("{name}", name)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = make_repo(
        tmp_path / "repo",
        {
            ".gitignore": ".codekavach/*\n!.codekavach/suppressions.yaml\n",
            "old.py": query("accounts"),
            "caller.py": CALLER.replace("{name}", "ledgers"),
            "helper.py": SAFE,
        },
    )
    git(root, "tag", "base")
    return root


def review(
    monkeypatch: pytest.MonkeyPatch,
    root: Path,
    overrides: dict[str, Any] | None = None,
    since: str | None = "base",
) -> tuple[ContextScan, ScriptedProvider]:
    provider = ScriptedProvider(script=[lambda _prompt: verdict(True, confidence="high")])
    options: dict[str, object] | None = {"diff_since": since} if since else None
    scan = scan_with(monkeypatch, root, provider, overrides, stages=ALL, ingest_options=options)
    return scan, provider


def findings(scan: ContextScan) -> list[Finding]:
    return scan.store.get_list(keys.FINDINGS, Finding)


def reviewed_paths(scan: ContextScan) -> set[str]:
    return {f.locations[0].path for f in findings(scan) if f.provenance.llm_reviews}


def reasons(scan: ContextScan) -> dict[str, int]:
    """How many candidates were not reviewed, by the recorded reason."""
    failures = scan.outcome.result.item_failures
    return dict(Counter(item.error_code for item in failures))


def test_the_ledger_holds_what_the_change_introduced_or_exposed(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    commit_files(repo, {"helper.py": UNSAFE, "new.py": query("invoices")}, "change")
    scan, provider = review(monkeypatch, repo)
    states = {(f.locations[0].path, f.change) for f in findings(scan)}
    assert states == {
        ("old.py", ChangeState.EXISTING),
        ("caller.py", ChangeState.EXPOSED),
        ("new.py", ChangeState.INTRODUCED),
    }
    mine = [f for f in findings(scan) if f.change and f.change.counts]
    assert len(provider.prompts) == len(mine) == len(scan.ledger(EgressOutcome.SENT))
    # Every entry of the ledger, also the ones that follow a request up, is about one of them.
    ids = {
        c.id
        for c in scan.store.get_list(keys.CANDIDATES, Candidate)
        if c.change and c.change.counts
    }
    assert {record.candidate_id for record in scan.ledger()} == ids
    assert reviewed_paths(scan) == {"caller.py", "new.py"}
    old = sum(1 for f in findings(scan) if f.change is ChangeState.EXISTING)
    assert reasons(scan) == {"existed_before_change": old}
    # a finding that needed no review is not one the model missed
    notices = read_notices(scan.outcome.state_dir, scan.scan_id)
    assert NOT_REVIEWED not in {notice.code for notice in notices}
    assert not StateLayout(scan.outcome.state_dir).base_dir(scan.scan_id).exists()


def test_a_change_that_adds_no_flaw_asks_nothing(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    commit_files(repo, {"old.py": "# moved down\n\n" + query("accounts")}, "change")
    scan, provider = review(monkeypatch, repo)
    assert provider.prompts == [] and scan.ledger() == []
    assert {f.change for f in findings(scan)} == {ChangeState.EXISTING}


def test_an_unknown_base_reviews_everything(monkeypatch: pytest.MonkeyPatch, repo: Path) -> None:
    scan, provider = review(monkeypatch, repo, since="no-such-branch")
    assert {f.change for f in findings(scan)} == {ChangeState.UNKNOWN}
    assert len(provider.prompts) == len(findings(scan)) > 0


@pytest.mark.privacy
def test_a_never_send_file_that_the_change_touches_is_not_sent(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    commit_files(repo, {"secrets_store/keys.py": query("vaults")}, "change")
    scan, provider = review(monkeypatch, repo)
    kept = [f for f in findings(scan) if f.locations[0].path == "secrets_store/keys.py"]
    assert kept and {f.change for f in kept} == {ChangeState.INTRODUCED}
    assert provider.prompts == [] and scan.texts() == []


@pytest.mark.privacy
def test_a_suppressed_and_a_known_finding_are_not_sent(
    monkeypatch: pytest.MonkeyPatch, repo: Path
) -> None:
    before, asked = review(monkeypatch, repo, since=None)
    (old,) = {f.fingerprint for f in findings(before) if f.locations[0].path == "old.py"}
    assert asked.prompts
    rules = 'suppressions:\n  - {rule: "*", path: old.py, justification: Agreed by Marguerite}\n'
    commit_files(repo, {".codekavach/suppressions.yaml": rules}, "accept")
    scan, provider = review(monkeypatch, repo, since=None)
    assert len(provider.prompts) == len(asked.prompts) - 1
    assert reasons(scan) == {"finding_suppressed": 1}
    assert {f.status.value for f in findings(scan) if f.fingerprint == old} == {"suppressed"}

    (repo / ".codekavach" / "suppressions.yaml").unlink()
    baseline = {"version": 1, "entries": [{"fingerprint": old}]}
    (repo / ".codekavach" / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
    scan, provider = review(monkeypatch, repo, since=None)
    assert len(provider.prompts) == len(asked.prompts) - 1
    assert reasons(scan) == {"finding_in_baseline": 1}


@pytest.mark.privacy
@pytest.mark.parametrize("level", ["L1", "L2", "L3"])
def test_the_words_of_a_justification_are_in_no_prompt(
    monkeypatch: pytest.MonkeyPatch, repo: Path, level: str
) -> None:
    """The change adds the marker, so the finding is reviewed and its code holds the words."""
    marked = query("invoices").replace(
        "    return str(", "    # codekavach:ignore[*] -- Marguerite accepted this\n    return str("
    )
    rules = "suppressions:\n  - {rule: '*', justification: Bartholomew wants it gone}\n"
    commit_files(repo, {"new.py": marked, ".codekavach/suppressions.yaml": rules}, "change")
    overrides = settings_overrides()
    overrides["privacy"]["level"] = level
    scan, provider = review(monkeypatch, repo, overrides)
    assert provider.prompts
    decided = [f.decision for f in findings(scan) if f.locations[0].path == "new.py"]
    assert decided and all(d is not None and d.state == "proposed" for d in decided)
    everything = "\n".join([*provider.prompts, *scan.texts()])
    for word in ("Marguerite", "Bartholomew", "codekavach:ignore"):
        assert word not in everything
