"""A whole scan reviewed by a command: ledger, restored names, the attestation (ADR-0019)."""

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.config.trust import is_restricted
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.enums import EgressOutcome, ScanStatus
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.cancel import CancellationToken
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.usage import read_pace
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.restore.models import RestoredVerdict
from codekavach.privacy.stages import review_rank
from codekavach.report.model.build import build_report_document
from codekavach.report.narrative.llm import request_model_summary
from tests.support.cli import run_cli
from tests.support.commands import prints, read_runs, write_command
from tests.support.context_scan import (
    PASSPHRASE_VARIABLE,
    STAGES,
    ContextScan,
    settings_overrides,
    write_project,
)
from tests.support.ingest import SALT_HEX, stages_registry

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the stand-in command is a POSIX script")

GRANTED = ConsentDecision(granted=True, source="flag")
# Names the function parameter by its stand-in, so that a restored answer names the real one.
ANSWER = """\
import re
names = re.findall(r"\\+ (var_\\d+)\\)", prompt)
answer = {"is_vulnerable": True, "confidence": "high", "cwe": [89],
    "reasoning": f"The value {names[-1]} is joined to the query.", "impact": "",
    "remediation": "", "needs_context": [], "cited_lines": []}
sys.stdout.write(json.dumps(answer))"""


def scan(
    monkeypatch: pytest.MonkeyPatch, root: Path, llm: dict[str, Any], **options: Any
) -> ContextScan:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
    overrides = settings_overrides()
    overrides["llm"] |= {"max_retries": 0, "max_repair_attempts": 0, **llm}
    loaded = load_settings(
        target=root,
        env={
            "CODEKAVACH_HOME": str(root.parent / "home"),
            "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
            "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": f"env:{PASSPHRASE_VARIABLE}",
        },
        cli_overrides=overrides,
    )
    outcome = run_scan(
        loaded,
        str(root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(*STAGES),
        consent=GRANTED,
        persist=False,
        **options,
    )
    return ContextScan(outcome, loaded.settings)


def bridge(tool: Path, **llm: Any) -> dict[str, Any]:
    entry = {"kind": "cli-bridge", "model": "local-model", "command": [str(tool)]}
    return {
        "allow_command_providers": True,
        "default_provider": "tool",
        "providers": {"tool": entry},
        **llm,
    }


def test_a_scan_is_reviewed_by_the_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", ANSWER)
    root = write_project(tmp_path)
    done = scan(monkeypatch, root, bridge(tool))
    (run,) = read_runs(tool.parent)

    # the ledger: one entry before the command started, one after it ended, for the same payload
    sent, completed = done.ledger()
    assert (sent.outcome, completed.outcome) == (EgressOutcome.SENT, EgressOutcome.COMPLETED)
    assert (sent.provider, sent.model, completed.ref_seq) == ("tool", "local-model", sent.seq)
    (recorded,) = done.texts()
    assert recorded in run["prompt"]

    # what the command saw is pseudonymised, and what the reader sees is not
    assert "clean_account" not in run["prompt"] and "account_id" not in run["prompt"]
    assert "app/views.py" not in run["prompt"] and str(root) not in json.dumps(run)
    (review,) = done.finding().provenance.llm_reviews
    assert review.is_vulnerable is True and review.ledger_seq == sent.seq
    reasoning = done.verdict().reasoning
    assert "checked is joined to the query" in reasoning and "var_" not in reasoning


def many_queries(tmp_path: Path, count: int) -> Path:
    text = """\
def balanceN(cursor, accountN):
    cursor.execute("SELECT xN FROM t WHERE id = " + accountN)
"""
    files = {f"app/view{n}.py": text.replace("N", str(n)) for n in range(count)}
    return write_project(tmp_path, files)


# Runs for {seconds}, and at first until {together} are running: a slow machine changes nothing.
TIMED = """
met = os.path.join(here, "met")
open(os.path.join(here, f"running-{{os.getpid()}}"), "w").close()
began = time.time()
while not os.path.exists(met) and time.time() < began + 30:
    if sum(name.startswith("running-") for name in os.listdir(here)) >= {together}:
        open(met, "w").close()
    time.sleep(0.02)
time.sleep({seconds})
os.remove(os.path.join(here, f"running-{{os.getpid()}}"))
with open(os.path.join(here, "spans"), "a") as log:
    log.write(f"{{began}} {{time.time()}}\\n")
"""
PLAIN = prints(
    {
        "is_vulnerable": True,
        "confidence": "high",
        "cwe": [89],
        "reasoning": "The value is joined to the query.",
        "impact": "",
        "remediation": "",
        "needs_context": [],
        "cited_lines": [],
    }
)


def spans(tool: Path) -> list[tuple[float, float]]:
    """When each command that answered started and ended."""
    lines = (tool.parent / "spans").read_text(encoding="utf-8").splitlines()
    return sorted((float(line.split()[0]), float(line.split()[1])) for line in lines)


@pytest.mark.parametrize("workers", [None, 1])
def test_commands_run_side_by_side_up_to_the_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, workers: int | None
) -> None:
    """Six requests of a second: about a third of the time with the default of three at once."""
    tool = write_command(
        tmp_path / "bin", "tool", TIMED.format(seconds=1, together=workers or 3) + PLAIN
    )
    llm = bridge(tool)
    if workers is not None:
        llm["providers"]["tool"]["options"] = {"concurrency": workers}
    done = scan(monkeypatch, many_queries(tmp_path, 6), llm)
    ran = spans(tool)
    assert len(ran) == 6
    most = max(sum(start <= at < end for start, end in ran) for at, _ in ran)
    assert most == (workers or 3)
    alone = sum(end - start for start, end in ran)
    together = max(end for _, end in ran) - ran[0][0]
    assert together < alone * 0.8 if workers is None else together >= alone

    records = done.ledger()
    assert [record.seq for record in records] == list(range(1, 13))
    assert done.reader.verify_chain().ok
    # published in review order, whatever order the answers came in
    queue = sorted(done.store.get_list(keys.CANDIDATES, Candidate), key=review_rank)
    reviewed = done.store.get_list(keys.VERDICTS_RESTORED, RestoredVerdict)
    assert [each.candidate_id for each in reviewed] == [each.id for each in queue]
    # the pace of these requests is known to the next scan of the same state directory
    pace = read_pace(done.outcome.state_dir, "tool", "local-model")
    assert pace is not None and pace >= 1


def test_an_interrupt_starts_no_further_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """What already runs ends and is recorded as answered; the rest is never sent."""
    tool = write_command(tmp_path / "bin", "tool", TIMED.format(seconds=2, together=1) + PLAIN)
    root, token = many_queries(tmp_path, 8), CancellationToken()

    def interrupt() -> None:
        while not read_runs(tool.parent):
            time.sleep(0.02)
        token.cancel()

    waiting = threading.Thread(target=interrupt, daemon=True)
    waiting.start()
    done = scan(monkeypatch, root, bridge(tool), cancellation=token)
    waiting.join(timeout=5)
    assert done.outcome.scan.status is ScanStatus.CANCELLED
    started = len(read_runs(tool.parent))
    assert 1 <= started <= 3
    outcomes = [record.outcome for record in done.ledger()]
    assert outcomes.count(EgressOutcome.SENT) == outcomes.count(EgressOutcome.COMPLETED) == started
    assert done.reader.verify_chain().ok


def test_the_attestation_says_what_a_command_can_do(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tool = write_command(tmp_path / "bin", "tool", ANSWER)
    done = scan(monkeypatch, write_project(tmp_path), bridge(tool))
    record = done.outcome.scan.model_copy(update={"provider": "tool"})  # as the report stage does
    document = build_report_document(record, [done.finding()], done.settings, None)
    assert document.privacy_attestation is not None
    shown = document.privacy_attestation.model_dump_json()
    text = build_attestation(done.outcome.state_dir, done.scan_id, done.settings).attestation_text
    for said in (shown, text):
        assert "runs a command on this machine" in said
        assert "cannot see or limit what that command sends" in said


def test_a_report_written_later_names_the_recipient_of_the_scan(tmp_path: Path) -> None:
    """The tier says who received the payloads; changing it afterwards changes no past scan."""
    tool, root = write_command(tmp_path / "bin", "tool", ANSWER), write_project(tmp_path)
    home = tmp_path / "home"
    home.mkdir()

    def configure(tier: str) -> None:
        (home / "config.toml").write_text(
            '[llm]\ntasks = ["triage"]\nverify = "off"\nallow_command_providers = true\n'
            'default_provider = "tool"\n[llm.providers.tool]\nkind = "cli-bridge"\nmodel = "m"\n'
            f'command = ["{tool}"]\ntrust_tier = "{tier}"\n'
            '[privacy.vault]\nkey_source = "passphrase"\n'
            f'passphrase = "env:{PASSPHRASE_VARIABLE}"\n',
            encoding="utf-8",
        )

    env = {PASSPHRASE_VARIABLE: "synthetic passphrase for tests only"}
    configure("public")
    scanned = run_cli(["scan", str(root), "--accept-egress", "--no-input"], env=env, home=home)
    assert len(read_runs(tool.parent)) == 1, scanned.stderr
    configure("local")
    out = tmp_path / "out"
    options = ["--format", "json", "--output-dir", str(out)]
    written = run_cli(["report", str(root), *options], env=env, home=home)
    assert written.exit_code == 0, written.stderr
    shown = json.loads((out / "report.json").read_text(encoding="utf-8"))["privacy_attestation"]
    assert shown["provider_is_local"] is False
    assert "whoever the command sends to" in shown["provider_terms"]
    score = run_cli(["privacy", "score", str(root), "--json"], env=env, home=home)
    assert score.json["data"]["provider_tier"] == "public"


def test_the_summary_runs_no_program_of_the_project(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tool = write_command(tmp_path / "bin", "tool", ANSWER)
    root = write_project(tmp_path)
    done = scan(monkeypatch, root, bridge(tool))
    summary = done.outcome.scan.summary
    assert summary is not None
    for project, runs in ((tool.parent, 1), (root, 2)):
        request_model_summary(
            summary,
            [],
            settings=done.settings,
            state_dir=done.outcome.state_dir,
            scan_id=done.scan_id,
            consent=GRANTED,
            project_root=project,
        )
        assert len(read_runs(tool.parent)) == runs


def test_a_dry_run_starts_no_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", ANSWER)
    done = scan(monkeypatch, write_project(tmp_path), bridge(tool), no_send=True)
    assert [record.outcome for record in done.ledger()] == [EgressOutcome.NOT_SENT_DRY_RUN]
    assert read_runs(tool.parent) == []


def test_a_project_file_can_neither_name_a_command_nor_allow_one(tmp_path: Path) -> None:
    from codekavach.config import ConfigError  # noqa: PLC0415

    root = write_project(tmp_path)
    text = (
        "schema_version = 1\n[llm]\nallow_command_providers = true\n"
        '[llm.providers.tool]\nkind = "cli-bridge"\nmodel = "m"\ncommand = ["tool"]\n'
        'command_allow_env = ["TOKEN"]\n'
    )
    (root / "codekavach.toml").write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        load_settings(target=root, env={"CODEKAVACH_HOME": str(tmp_path / "home")})
    refused = {issue.key for issue in caught.value.issues if issue.code == "CK-CFG-040"}
    assert {"llm.allow_command_providers", "llm.providers.tool.command"} <= refused
    assert is_restricted("llm.providers.tool.command_allow_env")


def test_naming_a_command_without_the_switch_is_a_configuration_error(tmp_path: Path) -> None:
    from codekavach.config import ConfigError  # noqa: PLC0415

    llm = bridge(tmp_path / "tool", allow_command_providers=False)
    with pytest.raises(ConfigError) as caught:
        load_settings(
            target=write_project(tmp_path),
            env={"CODEKAVACH_HOME": str(tmp_path / "home")},
            cli_overrides={"llm": llm},
        )
    (issue,) = caught.value.issues
    assert (issue.code, issue.key) == ("CK-CFG-031", "llm.allow_command_providers")
