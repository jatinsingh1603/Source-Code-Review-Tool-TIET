"""Changing the structure of a payload sends no word of a client and hides no gap (E26-02).

The perturbations write code: a helper, a call, a parenthesised body. They run after the names were
replaced, so what they write is made of stand-ins. Every one is on here, for a project in six
languages, and the text of every request is searched at each level that sends one.
"""

import re
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.pipeline import keys
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.pseudonymise.perturb import PERTURBATIONS
from tests.integration import test_privacy_pipeline as pipeline
from tests.integration.test_privacy_pipeline import (
    Run,
    run_and_capture,
    store_of,
    vault_passphrase,
)

__all__ = ["vault_passphrase"]
pytestmark = pytest.mark.privacy

CLIENT = re.compile(r"zorvex|quillon", re.IGNORECASE)
FILES = {
    "app/ledger.py": (
        "import sqlite3\n\n\ndef zorvex_sum(quillon_a, quillon_b):\n"
        "    return quillon_a + quillon_b\n\n\ndef zorvex_find(request, zorvex_db):\n"
        "    quillon_tag = 'Zorvex'\n    zorvex_mode = 7\n"
        "    quillon_id = request.args['quillon']\n"
        "    zorvex_db.execute('SELECT a FROM zorvex WHERE id = ' + quillon_id)\n"
    ),
    "web/ledger.js": (
        "const express = require('express');\nconst zorvexApp = express();\n"
        "zorvexApp.get('/quillon', (req, res) => {\n  const zorvexTag = 'Quillon';\n"
        "  const quillonMode = 7;\n  const zorvexId = req.query.id;\n"
        "  zorvexDb.query('SELECT a FROM zorvex WHERE id = ' + zorvexId);\n});\n"
    ),
    "web/ledger.rb": (
        "class ZorvexController < ApplicationController\n  def show\n    zorvex_tag = 'Quillon'\n"
        '    zorvex_mode = 7\n    Zorvex.where("id = #{params[:quillon]}")\n  end\nend\n'
    ),
    "deploy/zorvex.yaml": (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: zorvex}\nspec:\n  containers:\n"
        "    - name: quillon\n      image: zorvex/api:latest\n"
        "      securityContext: {privileged: true}\n"
    ),
}


def scan(tmp_path: Path, level: str, names: tuple[str, ...]) -> Run:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    for path, text in FILES.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8")
    perturb = dict.fromkeys(names, True)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-iac"))
        overrides: dict[str, object] = {"privacy": {"level": level, "perturb": perturb}}
        return run_and_capture(root, overrides=overrides)


@pytest.mark.parametrize("level", ["L2", "L3", "L4"])
def test_no_word_of_the_client_leaves_with_every_perturbation_on(
    tmp_path: Path, level: str
) -> None:
    run = scan(tmp_path, level, tuple(PERTURBATIONS))
    assert run.payloads and run.ledger
    for payload in run.payloads:
        assert CLIENT.search(payload.text.expose()) is None
    assert {record.outcome for record in run.ledger} == {
        EgressOutcome.SENT,
        EgressOutcome.COMPLETED,
    }
    assert not any(CLIENT.search(record.model_dump_json()) for record in run.ledger)


def test_what_a_perturbation_does_not_know_is_counted_and_attested(tmp_path: Path) -> None:
    names = ("normalise_layout", "elide_dead_context")
    run = scan(tmp_path, "L3", names)
    store = store_of(run.outcome)
    gaps = dict(store.get(keys.DISCLOSURE, DisclosureRows).perturbation_gaps())
    kinds = {c.locations[0].path.rsplit(".")[-1] for c in run.candidates}
    assert {"yaml", "rb"} <= kinds, "both kinds of gap must have a finding"
    assert re.fullmatch(r"\d+ \(ruby \d+, yaml \d+\)", gaps["elide_dead_context"])
    assert re.fullmatch(r"\d+ \(yaml \d+\)", gaps["normalise_layout"])  # any syntax tree will do
    attested = build_attestation(run.outcome.state_dir, str(run.outcome.scan.id), Settings())
    assert (
        f"does not know the language of {gaps['elide_dead_context']}" in attested.attestation_text
    )


def test_a_scan_without_perturbations_states_no_gap(tmp_path: Path) -> None:
    run = scan(tmp_path, "L3", ())
    rows = store_of(run.outcome).get(keys.DISCLOSURE, DisclosureRows)
    assert rows.perturbation_gaps() == ()
