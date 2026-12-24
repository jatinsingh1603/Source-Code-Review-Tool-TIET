"""A finding in a file with more lines than a payload may have is reviewed, and nothing leaks (I6).

At L1 and L2 the unit is the whole file. A long one used to be prepared whole, refused at the last
step for its length and never reviewed. Now the function of the finding is sent instead, which is
less code than the level allows.
"""

import re
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models.enums import EgressOutcome
from tests.integration import test_privacy_pipeline as pipeline
from tests.integration.test_privacy_pipeline import run_and_capture, vault_passphrase

__all__ = ["vault_passphrase"]
pytestmark = pytest.mark.privacy

CLIENT = re.compile(r"zorvex|quillon", re.IGNORECASE)
LINES = Settings().llm.defence.max_payload_lines
PAGE = (
    "\n\n@app.get('/quillon')\ndef zorvex_page():\n"
    "    quillon_name = request.args['quillon']\n"
    "    zorvex_db.execute('SELECT a FROM zorvex WHERE id = ' + quillon_name)\n    return 'ok'\n"
)


@pytest.mark.parametrize("level", ["L1", "L2", "L3", "L4"])
def test_a_long_file_is_cut_to_the_function_and_reviewed(tmp_path: Path, level: str) -> None:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    table = "".join(f"ZORVEX_{number} = {number}\n" for number in range(LINES))
    (root / "app.py").write_text(
        f"from flask import Flask, request\n\napp = Flask(__name__)\n{table}{PAGE}",
        encoding="utf-8",
    )
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-taint"))
        run = run_and_capture(root, overrides={"privacy": {"level": level}})
    assert run.payloads
    assert not run.outcome.result.item_failures
    assert {record.outcome for record in run.ledger} == {
        EgressOutcome.SENT,
        EgressOutcome.COMPLETED,
    }
    for payload in run.payloads:
        text = payload.text.expose()
        assert payload.text.line_count <= LINES
        assert "ZORVEX_7" not in text, "the rest of the file stays here"
        if level != "L1":
            assert CLIENT.search(text) is None
            assert payload.facts is None or CLIENT.search(payload.facts.model_dump_json()) is None
