"""The stub of a callee tells what the taint analysis found, and no word of the client (E11, I6).

A stub stands for a function whose code is not sent. The relations in it come from following the
calls of that function, so they are a new thing that leaves the machine: argument numbers and words
of a closed list, and nothing about a file that must not be sent.
"""

import re
from pathlib import Path

import pytest

from codekavach.core.models.enums import EgressOutcome
from tests.integration import test_privacy_pipeline as pipeline
from tests.integration.test_privacy_pipeline import Run, run_and_capture, vault_passphrase

__all__ = ["vault_passphrase"]
pytestmark = pytest.mark.privacy

CLIENT = re.compile(r"zorvex|quillon", re.IGNORECASE)
FILES = {
    "app/pages.py": (
        "from flask import Flask, request\n\nfrom app.zorvex_store import quillon_save\n"
        "from app.zorvex_text import zorvex_label\n\napp = Flask(__name__)\n\n\n"
        "@app.get('/quillon')\ndef zorvex_page():\n"
        "    quillon_name = zorvex_label('zorvex', request.args['quillon'])\n"
        "    zorvex_db.execute('SELECT a FROM zorvex WHERE id = ' + quillon_name)\n"
        "    quillon_save(quillon_name, 1)\n    return 'ok'\n"
    ),
    "app/zorvex_text.py": (
        "from app.zorvex_deep import quillon_same\n\n\n"
        "def zorvex_label(quillon_kind, zorvex_value):\n    return quillon_same(zorvex_value)\n"
    ),
    "app/zorvex_deep.py": "def quillon_same(zorvex_raw):\n    return zorvex_raw\n",
    "app/zorvex_store.py": (
        "import os\n\n\ndef quillon_save(zorvex_file, quillon_mode):\n"
        "    zorvex_done = os.system('zorvex-save ' + zorvex_file)\n"
    ),
}
SUMMARY = re.compile(r"^# (.*derived_(?:taint|syntactic))$", re.MULTILINE)


def scan(tmp_path: Path, level: str, **privacy: object) -> Run:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "app").mkdir()
    for name, text in FILES.items():
        (root / name).write_text(text, encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-taint"))
        # one function is shown and its callees are stubs
        shown = {"default_strategy": "enclosing_function"}
        overrides: dict[str, object] = {"privacy": {"level": level, "slice": shown, **privacy}}
        return run_and_capture(root, overrides=overrides)


def summaries(run: Run) -> set[str]:
    return {line for p in run.payloads for line in SUMMARY.findall(p.text.expose())}


@pytest.mark.parametrize("level", ["L2", "L3", "L4"])
def test_a_relation_leaves_without_a_word_of_the_client(tmp_path: Path, level: str) -> None:
    run = scan(tmp_path, level)
    assert run.payloads and run.ledger
    told = [line for line in summaries(run) if line.endswith("derived_taint")]
    if level == "L4":
        assert told == [], "a table of facts has no stub"
    else:
        assert any("argument_1_flows_to_return" in line for line in told)
        assert any("argument_0_reaches_subprocess_sink" in line for line in told)
    for payload in run.payloads:
        assert CLIENT.search(payload.text.expose()) is None
        assert payload.facts is None or CLIENT.search(payload.facts.model_dump_json()) is None
    assert {record.outcome for record in run.ledger} == {
        EgressOutcome.SENT,
        EgressOutcome.COMPLETED,
    }
    assert not any(CLIENT.search(record.model_dump_json()) for record in run.ledger)


def test_the_same_argument_is_named_in_the_summary_and_in_the_signature(tmp_path: Path) -> None:
    text = "\n".join(payload.text.expose() for payload in scan(tmp_path, "L3").payloads)
    assert re.search(
        r"^def (fn_\d+)\((param_\d+), (param_\d+)\): \.\.\.\n# [^\n]*argument_1_flows_to_return",
        text,
        re.MULTILINE,
    )


def test_what_a_file_that_is_never_sent_does_is_not_told(tmp_path: Path) -> None:
    """The label function only hands its argument to the other file; saying so would tell of it."""
    run = scan(tmp_path, "L3", never_send=["app/zorvex_deep.py"])
    told = summaries(run)
    assert any("argument_0_reaches_subprocess_sink" in line for line in told), "it rests on nothing"
    assert any("argument_1_flows_to_return" in line for line in told), "the text itself shows it"
    label = [line for line in told if "argument_1_flows_to_return" in line]
    assert all(line.endswith("derived_syntactic") for line in label)
