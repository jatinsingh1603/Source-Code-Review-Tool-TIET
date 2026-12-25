"""What a web project imports from its framework stops no review, and no client word leaves (I6).

A project names its own things after those of its framework: a module ``models``, a function
``login``, a string ``"signing"``. Such a name is replaced and goes into the vault. The names that
the code imports from the framework are public and stay in clear, and the guard has to tell the two
apart: it once refused half of the findings of a public Django project. Every request is searched
for the words of the client, and one that the renamer would leave in is still refused.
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

CLIENT = re.compile(r"zorvex|quillon", re.IGNORECASE)
VIEWS = """from django.contrib.auth.decorators import login_required
from django.core import signing
from django.core.signing import BadSignature
from django.db import connection, models
from django.http import HttpRequest, HttpResponse
from django.shortcuts import render

from zorvex import models as quillon_models
from zorvex.accounts import login


class ZorvexNote(models.Model):
    text = models.TextField()


def zorvex_kinds(request, kind):
    login(request, ["login", "signing", "models", "Signature"])
    page = kind + ".html"
    with connection.cursor() as cursor:
        cursor.execute("SELECT quillon FROM zorvex WHERE kind = '" + request.GET["kind"] + "'")
    return render(request, page)


@login_required
def zorvex_note(request: HttpRequest) -> HttpResponse:
    try:
        quillon = signing.loads(request.GET["quillon"])
    except BadSignature:
        return render(request, "zorvex/quillon.html")
    with connection.cursor() as cursor:
        cursor.execute("SELECT quillon FROM zorvex WHERE id = " + request.GET["id"])
    return render(request, "zorvex/note.html", {"note": quillon_models.first(quillon)})
"""
THEME = """import express from "express";
import theme from "./default";
import zorvexKinds from "./type";
type Quillon = { zorvexId: string };
const app = express();
app.get("/zorvex", (req, res) => {
  const quillon: Quillon = { zorvexId: req.query.id as string };
  zorvexDb.query("SELECT a FROM zorvex WHERE id = " + req.query.id);
  res.send(theme(zorvexKinds, quillon, name + ".svg", "zorvex/logo.svg"));
});
export default app;
"""


def scan(tmp_path: Path, level: str) -> Run:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "zorvex").mkdir()
    for name, text in {
        "zorvex/views.py": VIEWS,
        "zorvex/accounts.py": "def login(request, kinds):\n    request.kinds = kinds\n",
        "zorvex/models.py": "def first(quillon):\n    return quillon\n",
        "zorvex/app.ts": THEME,
    }.items():
        (root / name).write_text(text, encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-taint"))
        return run_and_capture(root, overrides={"privacy": {"level": level}})


@pytest.mark.parametrize("level", ["L2", "L3", "L4"])
def test_code_that_uses_its_framework_is_reviewed_and_no_client_word_leaves(
    tmp_path: Path, level: str
) -> None:
    run = scan(tmp_path, level)
    paths = {candidate.locations[0].path for candidate in run.candidates}
    assert paths == {"zorvex/views.py", "zorvex/app.ts"}
    assert not run.outcome.result.item_failures
    assert {str(p.candidate_id) for p in run.payloads} == {str(c.id) for c in run.candidates}
    assert {record.outcome for record in run.ledger} == {
        EgressOutcome.SENT,
        EgressOutcome.COMPLETED,
    }
    for record in run.ledger:
        assert CLIENT.search(record.model_dump_json()) is None
    texts = "\n".join(payload.text.expose() for payload in run.payloads)
    assert CLIENT.search(texts) is None
    if level != "L4":
        assert "import login_required" in texts
    if level == "L2":  # the whole file
        assert ".html" in texts and "import signing" in texts and "models.field_" in texts


def test_a_name_of_the_client_that_was_left_in_is_still_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The words beside a public import are searched as before."""
    restore = engine._restore_fixed_lines

    def leave_in(*arguments: object) -> str:
        text = restore(*arguments)  # type: ignore[arg-type]
        return text.replace("import login_required", "import login_required, zorvex_note")

    monkeypatch.setattr(engine, "_restore_fixed_lines", leave_in)
    monkeypatch.setattr(engine, "_check_survival", lambda *_: None)  # the guard alone
    monkeypatch.setattr(engine, "check_against", lambda *_, **__: None)
    run = scan(tmp_path, "L3")
    held = [p for p in run.payloads if "zorvex_note" in normalise(p.text.expose())]
    assert held
    blocked = pipeline.failures_of(run.outcome, "llm-review")
    assert {str(p.candidate_id) for p in held} <= set(blocked)
    assert set(blocked.values()) == {"egress_blocked"}
