"""A finding in a callback is reviewed with the call around it, and no client word leaves (I6).

The call that a callback is passed to starts before it and ends after it. Those lines are sent
since the cut does not parse without them, so they are searched here at every level that renames.
"""

import re
from pathlib import Path

import pytest

from codekavach.core.models.enums import EgressOutcome
from tests.integration import test_privacy_pipeline as pipeline
from tests.integration.test_privacy_pipeline import run_and_capture, vault_passphrase

__all__ = ["vault_passphrase"]
pytestmark = pytest.mark.privacy

CLIENT = re.compile(r"zorvex|quillon|vexalor", re.IGNORECASE)
PAGE = """$(function () {
    function refreshQuillon() {
        zorvexRequest = $.ajax({
            url: "https://vexalor-pay.in/quillon?" + zorvexQuery,
            headers: {"X-Zorvex-Key": quillonKey},
            success: function (data) {
                var zorvexBody = document.createElement("tbody");
                zorvexBody.innerHTML = location.hash;
            },
            error: function (vexalorError) {
                quillonLog("Zorvex ledger is down", vexalorError);
            }
        });
    }
    setInterval(refreshQuillon, 1000);
});
"""


@pytest.mark.parametrize("level", ["L2", "L3", "L4"])
def test_a_callback_is_reviewed_and_no_client_word_leaves(tmp_path: Path, level: str) -> None:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "zorvex.js").write_text(PAGE, encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-taint"))
        run = run_and_capture(root, overrides={"privacy": {"level": level}})
    assert run.candidates
    assert not run.outcome.result.item_failures
    assert {str(p.candidate_id) for p in run.payloads} == {str(c.id) for c in run.candidates}
    assert {r.outcome for r in run.ledger} == {EgressOutcome.SENT, EgressOutcome.COMPLETED}
    texts = "\n".join(payload.text.expose() for payload in run.payloads)
    assert CLIENT.search(texts) is None
    if level != "L4":
        assert "innerHTML" in texts and "headers" in texts
