"""What a coding assistant reads leaves the machine too: tiers, policy and record (E35, I1, I3, I4).

A real scan is stored whose findings hold everything that must not leave: a file name, a name of
the code, a person's address, a listed business term and a key in the text a model wrote, and the
message of the client's own rule. The MCP server is then asked through its own protocol, with the
CLI as the child process it is in production.
"""

import hashlib
import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from codekavach.cli import assistant
from codekavach.cli.ledger import VerifyContext, answers_step
from codekavach.config import load_settings
from codekavach.core.store.layout import StateLayout
from codekavach.integrations.mcp import server
from codekavach.privacy.assistant_view import Sharing, view_of
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.egress.assistant_answers import (
    ANSWERS_FILE,
    ANSWERS_HEAD_FILE,
    AnswerReader,
    AnswerWriter,
    open_answer_writer,
    open_answers,
)
from codekavach.privacy.egress.ledger import open_reader, open_writer
from tests.support.context_scan import (
    PASSPHRASE_VARIABLE,
    ScriptedProvider,
    line_with,
    scan_with,
    verdict,
    write_project,
)

FILE = "app/zanzibar_settlement.py"
NAME = "approve_wombat_loan"
TERM = "QuokkaPay"
PERSON = "priya.sharma@quokka-mail.in"
KEY = "AKIA" + "Q7ZX3MNP5RTV2WYB"
CUSTOM = "Kestrel desk forbids run_batch"
CANARIES = ("zanzibar", NAME, TERM, PERSON, KEY, "Kestrel")

CODE = f"""\
import os


def {NAME}(folder):
    os.system("tar cf out.tar " + folder)
"""
PRICING = """\
import os


def price_bond(coupon, years, rate, folder):
    total = 0
    factor = 1
    for year in range(1, years + 1):
        factor = factor * (1 + rate)
        if year % 2 == 0:
            total = total + coupon / factor
        else:
            total = total + (coupon * 3 - year) / factor
    while total > 1000:
        total = total - factor * 7
        if total < coupon:
            break
    os.system("tar cf out.tar " + folder)
    return {"total": round(total, 2), "factor": factor, "years": years}
"""
COPY = "app/ledger_sums.py"
COPIED = PRICING
for _old, _new in (("price_bond", "sum_up"), ("coupon", "alpha"), ("rate", "beta")):
    COPIED = COPIED.replace(_old, _new)
FILES = {
    "app/__init__.py": "",
    "core/pricing.py": PRICING,
    COPY: COPIED,
    FILE: CODE,
    "app/batch.py": "from jobs import run_batch\n\n\ndef nightly(name):\n    run_batch(name)\n",
    "hidden/keys.py": CODE,
    "held/payroll.py": CODE,
    "codekavach.toml": f"""\
[privacy]
domain_terms = ["{TERM}"]
never_send = ["hidden/**"]

[[privacy.paths]]
pattern = "held/**"
level = "L0"
""",
}
RULE = f"""\
id: kestrel.no-batch
languages: [python]
message: {CUSTOM}
severity: medium
confidence: high
metadata:
  cwe: [78]
  licence: MIT
  remediation: Ask the Kestrel desk.
match:
  any:
  - pattern: run_batch($X)
"""
SECRETS = f"Ask {PERSON} at {TERM} before you change it; the key is {KEY}."


def _answer(prompt: str) -> dict[str, Any]:
    line = line_with(prompt, "(")
    said = verdict(True, confidence="high", cited=[line], reasoning="The value reaches a shell.")
    return {**said, "cwe": [78], "impact": SECRETS, "remediation": SECRETS}


@pytest.fixture(scope="module")
def project(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """A project with a stored scan, and the environment of the operator who set it up."""
    base = tmp_path_factory.mktemp("exit")
    root = write_project(base, FILES)
    pack = base / "mit" / "packs" / "kestrel"
    pack.mkdir(parents=True)
    (pack / "pack.yaml").write_text(
        "id: kestrel\nversion: 1.0.0\nlicence: MIT\ndescription: Rules of the desk.\n"
        "languages: [python]\n",
        encoding="utf-8",
    )
    (pack / "no-batch.yaml").write_text(RULE, encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        for name in [key for key in os.environ if key.startswith("CODEKAVACH_")]:
            patch.delenv(name)
        patch.setenv("CODEKAVACH_HOME", str(base / "home"))
        patch.setenv("CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE", "passphrase")
        patch.setenv("CODEKAVACH_PRIVACY__VAULT__PASSPHRASE", f"env:{PASSPHRASE_VARIABLE}")
        patch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
        patch.setenv(server.ENABLED_ENV, "true")
        scan_with(
            patch,
            root,
            ScriptedProvider(script=[_answer]),
            {
                "llm": {"tasks": ["triage"], "verify": "off"},
                "engines": {"rule_paths": [str(pack)]},
            },
            persist=True,
        )
        yield root


def set_tier(patch: pytest.MonkeyPatch, tier: str, **more: bool) -> None:
    patch.setenv("CODEKAVACH_INTEGRATIONS__MCP__ASSISTANT_TIER", tier)
    for name, value in more.items():
        patch.setenv(f"CODEKAVACH_INTEGRATIONS__MCP__{name.upper()}", str(value).lower())


def ask(project: Path, tool: str, **arguments: Any) -> tuple[bool, str]:
    """``(is an error, text)`` of one tool call, as the assistant gets it."""
    reply = server.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": {"path": str(project), **arguments}},
        }
    )
    assert reply is not None
    result = reply["result"]
    return result["isError"], result["content"][0]["text"]


def read(project: Path, tool: str, **arguments: Any) -> dict[str, Any]:
    failed, text = ask(project, tool, **arguments)
    assert not failed, text
    answer: dict[str, Any] = json.loads(text)
    return answer


def answers_of(project: Path) -> AnswerReader:
    settings = load_settings(target=project).settings
    return open_answers(project / ".codekavach", settings)


def stored(project: Path) -> dict[str, dict[str, Any]]:
    """The stored findings by file, as the person sees them."""
    found = server._cli(["findings", str(project)], str(project))["data"]["findings"]
    return {item["locations"][0]["path"]: item for item in found}


def test_the_stored_findings_hold_what_must_not_leave(project: Path) -> None:
    found = stored(project)
    assert set(found) == {
        *(FILE, COPY, "app/batch.py", "core/pricing.py", "hidden/keys.py", "held/payroll.py")
    }
    text = json.dumps(found)
    for canary in CANARIES:
        assert canary in text, canary


def test_by_default_no_name_no_prose_and_no_text_of_a_custom_rule_is_told(project: Path) -> None:
    found = stored(project)
    texts = [ask(project, "list_findings")[1], ask(project, "privacy_summary")[1]]
    details = {path: ask(project, "get_finding", id=item["id"])[1] for path, item in found.items()}
    for text in (*texts, *details.values()):
        for canary in (*CANARIES, "batch", "payroll", "hidden/", "tar cf", "shell."):
            assert canary not in text, canary
    detail = json.loads(details[FILE])
    assert detail["rule"] == found[FILE]["provenance"]["engines"][0]["rule_id"]
    assert detail["rule_text"].startswith("A shell command is built from variable parts")
    assert detail["cwe"] == [78] and detail["line"] == 5
    assert detail["open"] == f"codekavach findings show {detail['id']}"
    assert "left out" in detail["notice"]
    custom = json.loads(details["app/batch.py"])
    assert custom["rule"] is None and custom["rule_text"] is None and custom["general_advice"]
    assert custom["file"] != detail["file"]
    assert detail["file"] in texts[0], "a file has one token in every answer"


@pytest.mark.parametrize(
    ("engine", "told"),
    [
        ("codekavach.rules", "codekavach.rules"),
        ("codekavach-taint", "codekavach-taint"),
        ("bandit", "bandit"),
        ("external-sarif.kestrel-lint", "external-sarif"),
        ("kestrel", "other"),
    ],
)
def test_an_engine_the_client_named_is_not_told(project: Path, engine: str, told: str) -> None:
    finding = json.loads(json.dumps(stored(project)[FILE]))
    finding["provenance"]["engines"][0]["engine"] = engine
    names = assistant._shipped_names()
    view = view_of(
        finding, Sharing(), standing="open", detail=True, file_token=lambda _path: "file-0",
        rules={}, shipped_names=names, weakness=lambda _cwe: ("", ""), clean=str,
    )  # fmt: skip
    assert view["engine"] == told and "kestrel" not in json.dumps(view)
    assert names.stage(f"analyse-engines:{engine}") == f"analyse-engines:{told}"
    assert names.stage("kestrel-stage") == "a stage"


def test_the_private_tier_tells_text_without_personal_data_terms_or_keys(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    set_tier(monkeypatch, "private")
    text = ask(project, "get_finding", id=stored(project)[FILE]["id"])[1]
    for canary in (TERM, PERSON, KEY, "zanzibar", "tar cf"):
        assert canary not in text, canary
    assert "before you change it" in json.loads(text)["remediation"]
    set_tier(monkeypatch, "private", share_paths=True, share_code=True)
    more = read(project, "get_finding", id=stored(project)[FILE]["id"])
    assert more["path"] == FILE
    assert any("os.system" in line["text"] for line in more["code"])


def test_the_local_tier_tells_the_full_text(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_tier(monkeypatch, "local")
    detail = read(project, "get_finding", id=stored(project)["app/batch.py"]["id"])
    assert detail["path"] == "app/batch.py" and CUSTOM in detail["description"]
    assert "code" not in detail


@pytest.mark.parametrize("tier", ["public", "private", "local"])
def test_a_file_that_is_never_sent_stays_withheld_at_every_tier(
    project: Path, monkeypatch: pytest.MonkeyPatch, tier: str
) -> None:
    found = stored(project)
    set_tier(monkeypatch, tier)
    listed = {item["id"]: item for item in read(project, "list_findings")["findings"]}
    hidden = found["hidden/keys.py"]["id"]
    for view in (listed[hidden], read(project, "get_finding", id=hidden)):
        assert set(view) - {"tier", "notice"} == {"id", "severity", "restricted"}
    held = listed[found["held/payroll.py"]["id"]]
    assert ("restricted" in held) is (tier != "local")
    # A filter would tell the status of a finding that is not to be told.
    fixed = read(project, "list_findings", status="fixed")["findings"]
    assert all("restricted" in item for item in fixed) and hidden in {i["id"] for i in fixed}


@pytest.fixture
def register(project: Path) -> Iterator[Any]:
    """``codekavach privacy protect`` in the project; what it registered is removed afterwards."""

    def run(*arguments: str) -> None:
        command = ["privacy", "protect", *arguments, "--project", str(project)]
        assert "error" not in server._cli(command, str(project))["data"]

    yield run
    run("remove", "--all", "--yes")


def restricted_files(project: Path) -> set[str]:
    listed = read(project, "list_findings")["findings"]
    withheld = {item["id"] for item in listed if "restricted" in item}
    return {path for path, item in stored(project).items() if item["id"] in withheld}


@pytest.mark.parametrize("tier", ["public", "private", "local"])
def test_registered_code_and_its_copies_stay_withheld_at_every_tier(
    project: Path, monkeypatch: pytest.MonkeyPatch, register: Any, tier: str
) -> None:
    set_tier(monkeypatch, tier)
    before = restricted_files(project)
    assert not before & {COPY, "core/pricing.py"}
    register("add", "core/pricing.py")
    assert restricted_files(project) == before | {COPY, "core/pricing.py"}
    view = read(project, "get_finding", id=stored(project)[COPY]["id"])
    assert set(view) == {"tier", "notice", "id", "severity", "restricted"}


def test_a_file_that_is_gone_is_withheld_while_code_is_registered(
    project: Path, register: Any
) -> None:
    register("add", "core/pricing.py")
    assert FILE not in restricted_files(project)
    (project / FILE).unlink()
    try:
        assert FILE in restricted_files(project)
    finally:
        (project / FILE).write_text(CODE, encoding="utf-8")


def test_code_held_to_l4_is_told_as_facts_only(
    project: Path, monkeypatch: pytest.MonkeyPatch, register: Any
) -> None:
    set_tier(monkeypatch, "private", share_paths=True, share_code=True)
    wanted = stored(project)[COPY]["id"]
    assert read(project, "get_finding", id=wanted)["path"] == COPY
    register("add", "core/pricing.py", "--as", "l4")
    view = read(project, "get_finding", id=wanted)
    assert view["held_to"] == "L4" and view["cwe"] == [78]
    assert not {"path", "title", "description", "remediation", "code"} & set(view)


def test_a_registered_value_is_in_no_answer(
    project: Path, monkeypatch: pytest.MonkeyPatch, register: Any, tmp_path: Path
) -> None:
    set_tier(monkeypatch, "local")
    wanted = stored(project)["app/batch.py"]["id"]
    assert CUSTOM in read(project, "get_finding", id=wanted)["description"]
    values = tmp_path / "values.txt"
    values.write_text("kestrel desk\n", encoding="utf-8")
    register("add-values", str(values))
    failed, text = ask(project, "get_finding", id=wanted)
    assert not failed and "Kestrel" not in text and json.loads(text)["restricted"]


def test_a_register_that_cannot_be_read_stops_every_answer(project: Path, register: Any) -> None:
    register("add", "core/pricing.py")
    store = project / ".codekavach" / "protected.json"
    store.write_bytes(store.read_bytes()[:-20])
    failed, text = ask(project, "list_findings")
    assert failed and "register of protected code" in text and "file-" not in text


def test_what_a_scan_withheld_as_registered_stays_withheld_after_the_removal(
    project: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # ``project`` sets up the operator's environment; this scan is of a project of its own.
    root = write_project(tmp_path, {"app/__init__.py": "", "app/pricing.py": PRICING})
    server._cli(["privacy", "protect", "add", "app/pricing.py", "--project", str(root)], str(root))
    scan_with(
        monkeypatch,
        root,
        ScriptedProvider(script=[_answer]),
        {"llm": {"tasks": ["triage"], "verify": "off"}},
        persist=True,
    )
    everything = ["privacy", "protect", "remove", "--all", "--yes", "--project", str(root)]
    server._cli(everything, str(root))
    (view,) = read(root, "list_findings")["findings"]
    assert set(view) == {"id", "severity", "restricted"}


def test_every_answer_leaves_one_record_and_none_of_its_text(project: Path) -> None:
    before = answers_of(project).records()
    failed, text = ask(project, "list_findings", min_severity="high")
    assert not failed
    records = answers_of(project).records()
    assert len(records) == len(before) + 1
    entry = records[-1]
    assert (entry.tool, entry.tier) == ("list_findings", "public")
    assert entry.answer_hash == hashlib.sha256(text.encode()).hexdigest()
    assert entry.byte_count == len(text.encode())
    assert set(entry.finding_ids) == {item["id"] for item in json.loads(text)["findings"]}
    raw = (project / ".codekavach" / "ledger" / ANSWERS_FILE).read_text(encoding="utf-8")
    assert "zanzibar" not in raw and "restricted" not in raw
    assert answers_of(project).verify().ok and answers_of(project).verify().seal == "keyed"
    # Told apart from what was sent to a provider.
    shown = server._cli(["privacy", "ledger", "show", str(project), "--scan", "all"], str(project))
    assert len(shown["data"]["assistant_answers"]) == len(records)
    assert shown["data"]["total"] == len(shown["data"]["records"])
    checked = server._cli(["privacy", "ledger", "verify", str(project)], str(project))
    assert checked["data"]["answers"]["entries"] == len(records)


def test_the_attestation_of_the_scan_counts_the_answers(project: Path) -> None:
    read(project, "list_findings")
    settings = load_settings(target=project).settings
    answers = answers_of(project)
    scan_id = str(answers.records()[-1].scan_id)
    attested = build_attestation(project / ".codekavach", scan_id, settings)
    assert attested.to_api()["assistant_answers"]["answers"] == answers.totals(scan_id).answers > 0
    assert "Separately from these payloads" in attested.attestation_text


def test_without_a_record_there_is_no_answer(project: Path) -> None:
    head = project / ".codekavach" / "ledger" / ANSWERS_HEAD_FILE
    read(project, "privacy_summary")  # so that there is a record
    kept = head.read_bytes()
    count = len(answers_of(project).records())
    head.write_bytes(b"{}")
    try:
        failed, text = ask(project, "list_findings")
    finally:
        head.write_bytes(kept)
    assert failed and "could not be recorded" in text and "file-" not in text
    assert len(answers_of(project).records()) == count


def test_a_cut_or_changed_record_is_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, "synthetic passphrase for tests only")
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE", "passphrase")
    monkeypatch.setenv("CODEKAVACH_PRIVACY__VAULT__PASSPHRASE", f"env:{PASSPHRASE_VARIABLE}")
    settings = load_settings(target=tmp_path).settings
    writer = open_answer_writer(tmp_path / "state", settings)
    for text in ("one", "two", "three"):
        writer.record(text, tool="scan", tier="public", scan_id=None)
    file = tmp_path / "state" / "ledger" / ANSWERS_FILE
    whole = file.read_bytes()
    lines = whole.splitlines(keepends=True)
    check = open_answers(tmp_path / "state", settings).verify
    assert check().ok
    for broken, reason in (
        (b"".join(lines[:2]), "entries_cut"),
        (whole.replace(b'"public"', b'"local"', 1), "entry_hash"),
        (lines[0] + lines[2], "seq_gap"),
        (whole[:-1], "truncated_line"),
    ):
        file.write_bytes(broken)
        assert (check().ok, check().reason) == (False, reason)
    file.write_bytes(whole)
    (file.parent / ANSWERS_HEAD_FILE).unlink()
    assert check().reason == "seal_missing"


KEPT = SecretStr("5a" * 32)


def test_an_entry_added_without_the_key_is_told_from_a_sealed_one(tmp_path: Path) -> None:
    layout = StateLayout(tmp_path / "state")
    writer = AnswerWriter(layout, open_writer(layout, key=KEPT))
    first = writer.record("one", tool="scan", tier="public", scan_id=None)
    assert writer.verify().unsealed == 0
    added = first.evolve(seq=2, prev_hash=first.entry_hash, entry_hash="")
    added = added.evolve(entry_hash=added.computed_hash())
    with (layout.root / "ledger" / ANSWERS_FILE).open("a", encoding="utf-8") as file:
        file.write(json.dumps(added.model_dump(mode="json"), sort_keys=True) + "\n")
    report = writer.verify()
    assert report.ok and report.unsealed == 1, "an interrupted append leaves one"
    step = answers_step(VerifyContext(open_reader(layout, key=KEPT), layout=layout))
    assert "not sealed yet" in step.summary
    assert [code for code, _text in step.warnings] == ["answers_tail_unsealed"]


@pytest.mark.parametrize("before", [0, 2])
def test_an_answer_given_during_the_check_is_not_taken_for_a_cut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, before: int
) -> None:
    layout = StateLayout(tmp_path / "state")
    writer = AnswerWriter(layout, open_writer(layout, key=KEPT))
    reader = AnswerReader(layout, open_reader(layout, key=KEPT))

    def add(count: int) -> None:
        for _ in range(count):
            writer.record("text", tool="scan", tier="public", scan_id=None)

    add(before)
    pending = [1, 2]

    def busy(read: Any) -> Any:
        def reads(self: AnswerReader) -> Any:
            if self is not reader or not pending:
                return read(self)
            add(pending.pop())
            found = read(self)
            add(1)  # and one more before anything else is read
            return found

        return reads

    monkeypatch.setattr(AnswerReader, "_read", busy(AnswerReader._read))
    report = reader.verify()
    assert (report.ok, report.reason, report.seal) == (True, None, "keyed")


@pytest.mark.parametrize(
    ("arguments", "allowed"),
    [
        ({"privacy_level": "L1"}, False),
        ({"provider": "openai"}, False),
        ({"privacy_level": "L0"}, True),
    ],
)
def test_a_scan_can_be_made_stricter_and_never_weaker(
    project: Path, monkeypatch: pytest.MonkeyPatch, arguments: dict[str, str], allowed: bool
) -> None:
    calls: list[list[str]] = []

    def cli(args: list[str], cwd: str) -> dict[str, Any]:
        calls.append(args)
        return {"data": {"scan_id": "scan_x", "answer": "{}", "entry": 1}}

    monkeypatch.setattr(server, "_cli", cli)
    failed, _ = ask(project, "scan", **arguments)
    assert failed is not allowed
    assert bool(calls) is allowed
    if allowed:
        assert calls[0][-3:] == ["--privacy-level", "L0", "--no-llm"]
        assert calls[1][1:] == [
            str(project), "--audience", "assistant", "--tool", "scan", "--scan", "scan_x",
        ]  # fmt: skip


@pytest.mark.parametrize("profile", [None, "airgapped"])
def test_the_server_does_not_start_when_it_is_switched_off(
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    profile: str | None,
) -> None:
    monkeypatch.chdir(project)
    monkeypatch.delenv(server.ENABLED_ENV)
    if profile is not None:
        monkeypatch.setenv("CODEKAVACH_PROFILE", profile)
    monkeypatch.setattr(server, "serve", lambda: pytest.fail("the server started"))
    with pytest.raises(SystemExit) as stopped:
        server.main([])
    assert stopped.value.code == 2 and "switched off" in capsys.readouterr().err


def test_an_error_tells_a_code_and_never_a_message(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failed, text = ask(project, "get_finding", id="find_none")
    assert failed and "no finding with this id" in text
    monkeypatch.setenv("CODEKAVACH_PRIVACY__LEVEL", "zanzibar")
    failed, text = ask(project, "list_findings")
    assert failed and "configuration is invalid" in text and "zanzibar" not in text


def test_the_person_sees_everything_with_the_command_the_answer_names(project: Path) -> None:
    item = stored(project)[FILE]
    shown = server._cli(["findings", "show", item["id"], "--project", str(project)], str(project))
    assert shown["data"]["locations"][0]["path"] == FILE
    assert PERSON in json.dumps(shown["data"])
