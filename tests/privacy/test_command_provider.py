"""A provider that runs a command stays behind the guard, the ticket and the ledger (ADR-0019).

The command is an executable written by the test, so what reached the process is read from the
process itself: its arguments, variables, working directory, files and standard input.
"""

import os
import signal
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.config.command_clients import CLIENTS
from codekavach.config.models.llm import PRESETS, ProviderKind
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.pipeline.cancel import CancellationToken
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.pipeline.signals import cancel_on_signals
from codekavach.core.store.layout import StateLayout
from codekavach.llm.providers.probe import _NoOriginals, probe_provider
from codekavach.llm.providers.registry import build_adapter
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress import command as command_module
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.egress.models import EgressBlocked
from codekavach.privacy.egress.probe import probe_payload, probe_scan_id
from codekavach.privacy.egress.session import Dispatch, EgressSession
from codekavach.privacy.egress.transport import SimpleRequest
from tests.support.commands import prints, read_runs, write_command

pytestmark = [
    pytest.mark.privacy,
    pytest.mark.skipif(os.name == "nt", reason="the stand-in command is a POSIX script"),
]

GRANTED = ConsentDecision(granted=True, source="flag")
SCAN = probe_scan_id()
SENT, COMPLETED, FAILED = EgressOutcome.SENT, EgressOutcome.COMPLETED, EgressOutcome.FAILED
# Synthetic values planted in CodeKavach's own environment; none may reach the command.
PLANTED = {
    "CODEKAVACH_AGENTROUTER_API_KEY": "planted-agentrouter",
    "CODEKAVACH_VAULT_PASSPHRASE": "planted-vault",
    "ANTHROPIC_API_KEY": "planted-anthropic",
    "OPENAI_API_KEY": "planted-openai",
    "AWS_SECRET_ACCESS_KEY": "planted-aws",
    "GITHUB_TOKEN": "planted-github",
    "SSH_AUTH_SOCK": "/planted/agent",
}
# What the interpreter of the stand-in or the operating system adds by itself.
ADDED_BY_THE_CHILD = {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"}


@pytest.fixture(autouse=True)
def planted(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in PLANTED.items():
        monkeypatch.setenv(name, value)


def configured(
    entry: dict[str, Any], *, allowed: bool = True, timeout: int = 20, **egress: Any
) -> Settings:
    return Settings.model_validate(
        {
            "llm": {
                "allow_command_providers": allowed,
                "timeout_seconds": timeout,
                "providers": {"tool": {"kind": "cli-bridge", "model": "m-1", **entry}},
            },
            "privacy": {"egress": {"encrypt_at_rest": False, **egress}},
        }
    )


def ask(
    settings: Settings,
    state: Path,
    *,
    dry_run: bool = False,
    project: Path | None = None,
    consent: ConsentDecision | None = GRANTED,
    change: Any = None,
) -> tuple[Dispatch, list[EgressOutcome], Any]:
    """Send the synthetic probe payload to the command: the result, the ledger and the request."""
    payload, task = probe_payload(), TriageTask()
    # Built while the switch is on, so that a refusal below is the guard's and not the adapter's.
    adapter = build_adapter("tool", settings.llm.providers["tool"], llm=settings.llm)
    request = adapter.prepare(task, payload)
    with EgressSession(
        settings=settings,
        state_dir=state,
        vault=_NoOriginals(),
        scan_id=SCAN,
        consent=consent,
        dry_run=dry_run,
        project_root=project,
    ) as session:
        result = session.dispatch(
            change(request) if change else request,
            provider="tool",
            model=request.model,
            task="triage",
            payload=payload,
            static_text=(*task.static_text(payload), *request.static_text),
        )
    records = open_reader(StateLayout(state), settings=settings).records(SCAN)
    return result, [record.outcome for record in records], request


def test_the_prompt_goes_to_standard_input_and_nowhere_else(tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    entry = {"command": [str(tool), "--model", "{model}", "--json"]}
    result, ledger, request = ask(configured(entry), tmp_path / "state", project=tmp_path / "repo")
    assert (result.kind, result.status, result.body) == ("answered", 200, b"answer")
    assert ledger == [SENT, COMPLETED]
    (run,) = read_runs(tool.parent)
    assert run["prompt"].encode() == request.body
    material = probe_payload().text.expose()
    assert material in run["prompt"]
    assert run["argv"] == ["--model", "m-1", "--json"]
    around = [*run["argv"], *run["env"], *run["env"].values(), run["cwd"]]
    lines = [line.strip() for line in material.splitlines() if len(line.strip()) > 8]
    assert lines and not [line for line in lines if any(line in text for text in around)]


def test_the_command_sees_a_closed_set_of_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TOOL_REGION", "eu")
    monkeypatch.setenv("TOOL_OTHER", "not listed")
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    settings = configured({"command": [str(tool)], "command_allow_env": ["TOOL_REGION"]})
    assert ask(settings, tmp_path / "state")[0].kind == "answered"
    (run,) = read_runs(tool.parent)
    seen = run["env"]
    permitted = {"PATH", "HOME", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LANGUAGE", "TZ"}
    permitted |= {"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"}
    assert set(seen) - ADDED_BY_THE_CHILD <= permitted | {"TOOL_REGION"}
    assert seen["TOOL_REGION"] == "eu"
    assert not [value for value in PLANTED.values() if value in seen.values()]


def test_a_secret_under_another_name_does_not_reach_the_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runner checks this again, for settings that did not come through the loader (I3)."""
    monkeypatch.setenv("BANK_PASS", "planted-bank-passphrase")
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    settings = configured({"command": [str(tool)], "command_allow_env": ["BANK_PASS"]})
    vault = settings.privacy.vault.model_copy(update={"passphrase": "env:BANK_PASS"})
    privacy = settings.privacy.model_copy(update={"vault": vault})
    ask(settings.model_copy(update={"privacy": privacy}), tmp_path / "state")
    (run,) = read_runs(tool.parent)
    assert "planted-bank-passphrase" not in run["env"].values()


def test_the_command_runs_in_an_empty_private_directory_that_is_deleted(tmp_path: Path) -> None:
    tool = write_command(
        tmp_path / "bin", "tool", "open('left', 'w').write(prompt)\n" + prints("answer")
    )
    project = tmp_path / "repo"
    project.mkdir()
    ask(configured({"command": [str(tool)]}), tmp_path / "state", project=project)
    (run,) = read_runs(tool.parent)
    work = Path(run["cwd"])
    assert run["listing"] == [] and not work.is_relative_to(project)
    assert not work.parent.exists()  # with the copy of the prompt the command left in it
    assert run["group"] == run["pid"]


def test_nothing_runs_while_the_switch_is_off(tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    settings = configured({"command": [str(tool)]}, allowed=False)
    result, ledger, _ = ask(settings, tmp_path / "state")
    assert (result.kind, result.block_code) == ("blocked", "provider_not_allowed")
    assert ledger == [EgressOutcome.BLOCKED] and read_runs(tool.parent) == []


def test_the_runner_checks_the_switch_again(tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    settings = configured({"command": [str(tool)]}, allowed=False)
    request = build_adapter("tool", settings.llm.providers["tool"]).prepare(
        TriageTask(), probe_payload()
    )
    guard = SimpleNamespace(redeem=lambda *a, **k: pytest.fail("the ticket was used"))
    runner = command_module.CommandRunner(guard, settings)  # type: ignore[arg-type]
    ticket: Any = SimpleNamespace(provider="tool")
    with pytest.raises(EgressBlocked, match="command_providers_not_allowed"):
        runner.send(request, ticket, model="m-1")
    assert read_runs(tool.parent) == []


def test_consent_is_needed_like_for_a_hosted_provider(tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    settings = configured({"command": [str(tool)]})
    assert settings.llm.providers["tool"].effective_trust_tier == "public"
    result, _, _ = ask(settings, tmp_path / "state", consent=None)
    assert result.block_code == "consent_missing" and read_runs(tool.parent) == []


def test_a_dry_run_starts_nothing(tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    result, ledger, _ = ask(configured({"command": [str(tool)]}), tmp_path / "s", dry_run=True)
    assert result.kind == "dry_run" and ledger == [EgressOutcome.NOT_SENT_DRY_RUN]
    assert read_runs(tool.parent) == []


@pytest.mark.parametrize("change", ["body", "url", "headers"])
def test_a_request_that_is_not_the_guarded_prompt_is_refused(tmp_path: Path, change: str) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))

    def altered(request: Any) -> SimpleRequest:
        fields = {"url": request.url, "headers": dict(request.headers), "body": request.body}
        fields[change] = {
            "body": b"something else",
            "url": "cli://other",
            "headers": {"x-extra": "metadata"},
        }[change]
        return SimpleRequest("POST", **fields)

    result, _, _ = ask(configured({"command": [str(tool)]}), tmp_path / "state", change=altered)
    assert result.kind in {"blocked", "failed"} and result.block_code is not None
    assert read_runs(tool.parent) == []


def test_a_slow_command_is_ended_with_everything_it_started(tmp_path: Path) -> None:
    helper = (
        "import subprocess\n"
        "helper = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "open(os.path.join(here, 'helper'), 'w').write(str(helper.pid))\n"
        "time.sleep(60)"
    )
    tool = write_command(tmp_path / "bin", "tool", helper)
    started = time.monotonic()
    result, ledger, _ = ask(configured({"command": [str(tool)]}, timeout=2), tmp_path / "state")
    assert (result.kind, result.error_kind) == ("failed", "timeout")
    assert ledger == [SENT, FAILED] and time.monotonic() - started < 20
    pid = int((tool.parent / "helper").read_text())
    assert _ended(pid)


def _ended(pid: int) -> bool:
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        stat = Path(f"/proc/{pid}/stat")
        if stat.exists() and ") Z " in stat.read_text():
            return True
        time.sleep(0.1)
    return False


def test_a_second_interrupt_leaves_no_command_behind(tmp_path: Path) -> None:
    """The program is in a group of its own, so the terminal's Ctrl-C does not reach it."""
    tool = write_command(tmp_path / "bin", "tool", "time.sleep(60)")
    settings = configured({"command": [str(tool)]}, timeout=50)
    seen: dict[str, bool] = {}

    def at_exit(_status: int) -> None:
        (run,) = read_runs(tool.parent)
        seen["ended"], seen["deleted"] = _ended(run["pid"]), not Path(run["cwd"]).parent.exists()

    with cancel_on_signals(CancellationToken(), hard_exit=at_exit):
        scan = threading.Thread(target=ask, args=(settings, tmp_path / "state"))
        scan.start()
        while not read_runs(tool.parent):
            time.sleep(0.05)
        signal.raise_signal(signal.SIGINT)
        assert seen == {}
        signal.raise_signal(signal.SIGINT)
        scan.join(timeout=20)
    assert seen == {"ended": True, "deleted": True} and not scan.is_alive()


def test_several_commands_keep_the_ledger_in_order(tmp_path: Path) -> None:
    """One lock guards, records and starts; the answers may come in any order."""
    slow = "import random; time.sleep(0.05 + random.random() / 5); sys.stdout.write('answer')"
    tool = write_command(tmp_path / "bin", "tool", slow)
    settings = configured({"command": [str(tool)]})
    payload, task = probe_payload(), TriageTask()
    adapter = build_adapter("tool", settings.llm.providers["tool"], llm=settings.llm)
    request = adapter.prepare(task, payload)
    session = EgressSession(
        settings=settings,
        state_dir=tmp_path / "state",
        vault=_NoOriginals(),
        scan_id=SCAN,
        consent=GRANTED,
    )

    def one(_: int) -> str:
        return session.dispatch(
            request,
            provider="tool",
            model=request.model,
            task="triage",
            payload=payload,
            static_text=(*task.static_text(payload), *request.static_text),
        ).kind

    with session, ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(one, range(8))) == ["answered"] * 8
    reader = open_reader(StateLayout(tmp_path / "state"), settings=settings)
    records = list(reader.records(SCAN))
    assert [record.seq for record in records] == list(range(1, 17))
    sent = [record.seq for record in records if record.outcome == SENT]
    answered = [record.ref_seq or 0 for record in records if record.outcome == COMPLETED]
    assert len(sent) == 8 and sorted(answered) == sent
    assert all(r.ref_seq < r.seq for r in records if r.outcome == COMPLETED and r.ref_seq)
    assert reader.verify_chain().ok
    directories = {run["cwd"] for run in read_runs(tool.parent)}
    assert len(directories) == 8 and not [each for each in directories if Path(each).exists()]


def test_a_command_that_does_not_read_its_input_is_not_waited_for(tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"), reads=False)
    assert ask(configured({"command": [str(tool)]}), tmp_path / "state")[0].body == b"answer"


def test_a_helper_that_holds_the_output_open_does_not_delay_the_answer(tmp_path: Path) -> None:
    helper = (
        "import subprocess\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
    )
    tool = write_command(tmp_path / "bin", "tool", helper + prints("answer"))
    started = time.monotonic()
    result, _, _ = ask(configured({"command": [str(tool)]}, timeout=40), tmp_path / "state")
    assert result.body == b"answer" and time.monotonic() - started < 20


def test_the_output_is_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(command_module, "MAX_RESPONSE_BYTES", 1000)
    tool = write_command(tmp_path / "bin", "tool", "print('x' * 5000, flush=True)\ntime.sleep(60)")
    result, ledger, _ = ask(configured({"command": [str(tool)]}), tmp_path / "state")
    assert (result.kind, result.error_kind) == ("failed", "response_too_large")
    assert ledger == [SENT, FAILED] and result.body == b""


def test_an_exit_code_other_than_zero_is_an_error_answer(tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("no") + "\nsys.exit(3)")
    result, ledger, _ = ask(configured({"command": [str(tool)]}), tmp_path / "state")
    assert result.status == command_module.COMMAND_FAILED_STATUS
    assert result.headers[command_module.EXIT_CODE_HEADER] == "3"
    assert ledger == [SENT, COMPLETED]


def test_a_program_inside_the_project_is_not_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "repo"
    tool = write_command(project / "bin", "tool", prints("answer"))
    monkeypatch.setenv("PATH", os.pathsep.join([str(tool.parent), "bin", "", os.environ["PATH"]]))
    for spelling in ("tool", str(tool)):
        settings = configured({"command": [spelling]})
        result, ledger, _ = ask(settings, tmp_path / "state" / spelling[-4:], project=project)
        assert result.refusal == "command_not_found" and ledger[-1] is FAILED
    assert read_runs(tool.parent) == []


def test_the_probe_runs_no_program_of_the_project(tmp_path: Path) -> None:
    project = tmp_path / "repo"
    tool = write_command(project / "bin", "tool", prints("answer"))
    settings = configured({"command": [str(tool)]})
    probe = probe_provider(
        "tool",
        settings,
        consent=GRANTED,
        state_dir=tmp_path / "state",
        project_root=project,
    )
    assert (probe.ok, probe.reason_code) == (False, "command_not_found")
    assert read_runs(tool.parent) == []


def test_a_private_directory_inside_the_project_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    project = tmp_path / "repo"
    project.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(project))
    result, _, _ = ask(configured({"command": [str(tool)]}), tmp_path / "state", project=project)
    assert result.refusal == "command_workspace_not_private"
    assert read_runs(tool.parent) == [] and list(project.iterdir()) == []


def test_the_configured_proxy_reaches_the_command(tmp_path: Path) -> None:
    tool = write_command(tmp_path / "bin", "tool", prints("answer"))
    proxy = "http://proxy.example.test:3128"
    ask(configured({"command": [str(tool)]}, proxy_url=proxy), tmp_path / "state")
    (run,) = read_runs(tool.parent)
    assert run["env"]["HTTPS_PROXY"] == run["env"]["HTTP_PROXY"] == proxy


@pytest.mark.parametrize("name", sorted(name for name, preset in PRESETS.items() if preset.command))
def test_a_client_gets_its_own_key_and_no_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    preset = PRESETS[name]
    assert preset.kind is ProviderKind.CLI_BRIDGE
    client = CLIENTS[str(preset.options["client"])]
    tool = write_command(tmp_path / "bin", client.executable, prints("answer"))
    monkeypatch.setenv("PATH", os.pathsep.join([str(tool.parent), os.environ["PATH"]]))
    settings = Settings.model_validate(
        {
            "llm": {"allow_command_providers": True, "providers": {"tool": {"preset": name}}},
            "privacy": {"egress": {"encrypt_at_rest": False}},
        }
    )
    result, _, request = ask(settings, tmp_path / "state")
    assert result.kind == "answered"
    (run,) = read_runs(tool.parent)
    key = PLANTED["CODEKAVACH_AGENTROUTER_API_KEY"]
    assert run["env"][client.key_variable] == key
    assert [name for name, value in run["env"].items() if value == key] == [client.key_variable]
    others = [value for value in PLANTED.values() if value != key]
    assert not [value for value in others if value in run["env"].values()]
    assert key not in " ".join(run["argv"]) + "".join(run["files"].values())
    assert run["prompt"].encode() == request.body
    told = " ".join(run["argv"]) + "".join(run["files"].values())
    assert "agentrouter.org" in told + str(run["env"]) and str(preset.model) in told
