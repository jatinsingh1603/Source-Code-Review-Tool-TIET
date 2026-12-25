"""Code that sends a token is reviewed, and neither a secret nor a client name leaves (I2, I6).

``{"X-CSRFToken": token}`` hands a variable on. The name of the header is public and stays, so the
request reads ``{"X-CSRFToken": var_12}``, which the guard's second search for secrets took for a
token without quotes. The secrets of the file are searched here at every level that renames, and
one that redaction would miss is still refused.
"""

import re
from pathlib import Path

import pytest

from codekavach.core.models.enums import EgressOutcome
from codekavach.privacy.egress.textview import normalise
from codekavach.privacy.pseudonymise import engine
from tests.integration import test_privacy_pipeline as pipeline
from tests.integration.test_privacy_pipeline import Run, run_and_capture, vault_passphrase

__all__ = ["vault_passphrase"]
pytestmark = pytest.mark.privacy

PASSWORD = "Bafolun-4821-kerim!"  # pragma: allowlist secret
CLIENT = re.compile(r"zorvex|quillon|bafolun|kerim", re.IGNORECASE)
# Twelve variables: the detectors take only a name with two digits for a token.
NAMES = [f"zorvex_{letter}" for letter in "abcdefghijkl"]
LOGIN = f"""import requests
from flask import Flask, request

app = Flask(__name__)
ZORVEX_PASSWORD = "{PASSWORD}"


@app.route("/zorvex/login")
def zorvex_login():
    {"; ".join(f'{name} = request.args["{name}"]' for name in NAMES)}
    quillon = [{", ".join(f'{{"X-CSRFToken": {name}}}' for name in NAMES)}]
    quillon.append({{"X-CSRFToken": ZORVEX_PASSWORD}})
    return requests.post("https://" + zorvex_a, json=[{", ".join(NAMES)}], headers=quillon).text
"""


def scan(tmp_path: Path, level: str) -> Run:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "zorvex.py").write_text(LOGIN, encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-taint"))
        return run_and_capture(root, overrides={"privacy": {"level": level}})


@pytest.mark.parametrize("level", ["L2", "L3", "L4"])
def test_a_request_with_a_token_is_reviewed_and_no_secret_leaves(
    tmp_path: Path, level: str
) -> None:
    run = scan(tmp_path, level)
    assert run.payloads
    assert not run.outcome.result.item_failures
    assert {r.outcome for r in run.ledger} == {EgressOutcome.SENT, EgressOutcome.COMPLETED}
    texts = "\n".join(payload.text.expose() for payload in run.payloads)
    assert CLIENT.search(texts) is None
    if level != "L4":
        assert re.search(r'"X-CSRFToken": var_\d\d', texts)


def test_a_secret_beside_a_renamed_variable_is_still_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    restore = engine._restore_fixed_lines

    def leave_in(*arguments: object) -> str:
        text = restore(*arguments)  # type: ignore[arg-type]
        return re.sub(r'("X-CSRFToken": var_\d+)', rf'\1, "X-CSRFToken": {PASSWORD}', text)

    monkeypatch.setattr(engine, "_restore_fixed_lines", leave_in)
    monkeypatch.setattr(engine, "_check_survival", lambda *_: None)  # the guard alone
    monkeypatch.setattr(engine, "check_against", lambda *_, **__: None)
    run = scan(tmp_path, "L3")
    held = [p for p in run.payloads if "bafolun" in normalise(p.text.expose())]
    assert held
    blocked = pipeline.failures_of(run.outcome, "llm-review")
    assert {str(p.candidate_id) for p in held} <= set(blocked)
