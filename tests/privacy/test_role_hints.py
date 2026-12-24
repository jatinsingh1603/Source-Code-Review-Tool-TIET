"""A role behind a stand-in says what the analysis found and holds no word of the client (E09-01).

``privacy.pseudonym.role_hints`` is on here. The scan is a real one: the data flow comes from the
taint engine and the access checks from the access map.
"""

import re
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models import SanitisedPayload
from codekavach.core.models.disclosure import ROLE_HINTS, DisclosureRows
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.pipeline import keys
from codekavach.privacy.attestation import build_attestation
from codekavach.privacy.pseudonymise.generator import SecurityRole, hinted_in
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
ROLES = "|".join(role.value for role in SecurityRole)
FILES = {
    "app/ledger.py": (
        "import sqlite3\nfrom functools import wraps\n\n"
        "from flask import Flask, abort, request, session\n\n"
        "app = Flask(__name__)\nzorvex_db = sqlite3.connect('quillon.db')\n"
        "\n\ndef quillon_check(zorvex_view):\n    @wraps(zorvex_view)\n"
        "    def quillon_inner(*args, **kwargs):\n"
        "        if session.get('quillon') != 'zorvex':\n            abort(403)\n"
        "        return zorvex_view(*args, **kwargs)\n\n    return quillon_inner\n\n\n"
        "@app.get('/zorvex/<quillon_id>')\n@quillon_check\ndef zorvex_show(quillon_id):\n"
        "    zorvex_name = request.args['quillon']\n"
        "    quillon_sql = 'SELECT a FROM zorvex WHERE id = ' + zorvex_name\n"
        "    return str(zorvex_db.execute(quillon_sql).fetchall())\n"
    ),
    "web/ledger.js": (
        "const express = require('express');\nconst zorvexApp = express();\n"
        "zorvexApp.get('/quillon', (req, res) => {\n  const zorvexId = req.query.id;\n"
        "  const quillonSql = 'SELECT a FROM zorvex WHERE id = ' + zorvexId;\n"
        "  zorvexDb.query(quillonSql);\n});\n"
    ),
}


def scan(tmp_path: Path, level: str, *, hints: bool = True, link_mode: str = "per_scan") -> Run:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    for path, text in FILES.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-taint"))
        pseudonym = {"role_hints": hints, "link_mode": link_mode}
        overrides: dict[str, object] = {"privacy": {"level": level, "pseudonym": pseudonym}}
        return run_and_capture(root, overrides=overrides)


def hints_of(payloads: list[SanitisedPayload]) -> set[str]:
    return set().union(*(hinted_in(payload.text.expose()) for payload in payloads))


@pytest.mark.parametrize("level", ["L2", "L3", "L4"])
def test_no_word_of_the_client_leaves_with_a_role(tmp_path: Path, level: str) -> None:
    run = scan(tmp_path, level)
    assert run.payloads and run.ledger
    shown = hints_of(run.payloads)
    assert bool(shown) is (level != "L4"), "a table of facts shows no name"
    assert all(re.fullmatch(rf"[a-z]+_[1-9][0-9]*_(?:{ROLES})", token) for token in shown)
    for payload in run.payloads:
        assert CLIENT.search(payload.text.expose()) is None
    assert {record.outcome for record in run.ledger} == {
        EgressOutcome.SENT,
        EgressOutcome.COMPLETED,
    }
    assert not any(CLIENT.search(record.model_dump_json()) for record in run.ledger)


@pytest.mark.parametrize("link_mode", ["per_scan", "per_request", "per_engagement"])
def test_the_names_of_the_flow_carry_their_part_in_every_link_mode(
    tmp_path: Path, link_mode: str
) -> None:
    run = scan(tmp_path, "L3", link_mode=link_mode)
    sql = [p for p in run.payloads if ".execute(" in p.text.expose()]
    assert sql
    text = sql[0].text.expose()
    assert re.search(r"var_\d+_tainted = request\.args", text)
    assert re.search(r"\.execute\((?:var|const)_\d+_sink_arg\)", text)
    script = [p.text.expose() for p in run.payloads if "const " in p.text.expose()]
    assert any(re.search(r"_\d+_tainted = param_\d+\.query", text) for text in script)
    assert any(re.search(r"\.query\(\w+_\d+_sink_arg\)", text) for text in script)


def test_an_access_check_that_was_read_is_marked(tmp_path: Path) -> None:
    run = scan(tmp_path, "L3")
    assert any(
        re.search(r"^@(?:fn|var)_\d+_authz$", p.text.expose(), re.MULTILINE) for p in run.payloads
    )


def test_no_role_is_shown_when_the_setting_is_off_or_names_stay(tmp_path: Path) -> None:
    (tmp_path / "off").mkdir()
    (tmp_path / "clear").mkdir()
    assert not hints_of(scan(tmp_path / "off", "L3", hints=False).payloads)
    clear = scan(tmp_path / "clear", "L1").payloads
    assert clear and not hints_of(clear)
    assert Settings().privacy.pseudonym.role_hints is False


def test_the_number_of_payloads_with_a_role_is_kept_and_attested(tmp_path: Path) -> None:
    run = scan(tmp_path, "L3")
    shown = sum(bool(hinted_in(payload.text.expose())) for payload in run.payloads)
    rows = dict(store_of(run.outcome).get(keys.DISCLOSURE, DisclosureRows).rows)
    assert rows[ROLE_HINTS] == str(shown) and shown
    text = build_attestation(run.outcome.state_dir, str(run.outcome.scan.id), Settings())
    assert f"In {shown} payload(s) a renamed name carries the part" in text.attestation_text


def test_the_text_without_its_roles_is_the_text_of_a_scan_without_them(tmp_path: Path) -> None:
    (tmp_path / "on").mkdir()
    (tmp_path / "off").mkdir()
    hinted = scan(tmp_path / "on", "L3").payloads
    plain = scan(tmp_path / "off", "L3", hints=False).payloads
    without = [re.sub(rf"(_[0-9]+)_(?:{ROLES})\b", r"\1", p.text.expose()) for p in hinted]
    assert without == [payload.text.expose() for payload in plain]
    assert {payload.level for payload in hinted} == {PrivacyLevel.L3}
