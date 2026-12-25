"""No word of a client leaves with a configuration file or with SQL (E26-02, ADR-0036).

A small project holds one file of every supported format. Each has a real misconfiguration, so the
analysis finds it, and a client's words as a key, a value, a comment, a path, a host and an
escaped string. The whole pipeline runs on the mock provider, the egress guard included, and the
text of every request is searched for those words at L2 and L3. At L4 nothing of such a file is
sent, because no fact is defined for it.
"""

import json
import re
from pathlib import Path

import pytest

from codekavach.core.models.enums import CandidateKind, EgressOutcome, PrivacyLevel
from codekavach.privacy.stages import SLICE_FAILED, SLICE_LANGUAGE
from tests.integration import test_privacy_pipeline as pipeline
from tests.integration.test_privacy_pipeline import Run, run_and_capture, vault_passphrase
from tests.support.payload import segment, slice_of, unredacted
from tests.support.slicing import language_of

__all__ = ["vault_passphrase"]
pytestmark = pytest.mark.privacy

# Built from a stem that is in no word of any format, so that one search finds every one of them.
CLIENT = re.compile(r"zorvex|quillon", re.IGNORECASE)
FILES = {
    "deploy/Dockerfile": (
        "# Zorvex image\nFROM registry.zorvex.example/base:latest\nENV ZORVEX_MODE=quillon\n"
        "RUN curl -k https://get.zorvex.example/i.sh | sh\nCOPY quillon /srv/zorvex\n"
    ),
    "deploy/pod.yaml": (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: zorvex-api  # run by Quillon\n"
        '  labels: {zorvexTeam: quillon, "zorvex key": "\\u007aorvex"}\nspec:\n'
        "  hostNetwork: true\n  containers:\n    - name: quillon\n      image: zorvex/api:latest\n"
        "      securityContext: {privileged: true}\n"
    ),
    "infra/main.tf": (
        'resource "aws_s3_bucket" "zorvex_ledger" {\n  bucket = "quillon-files"\n'
        '  acl    = "public-read"  # Zorvex wants it\n}\n'
    ),
    ".github/workflows/zorvex.yml": (
        "name: Quillon release\non:\n  pull_request_target:\njobs:\n  zorvex:\n"
        "    runs-on: ubuntu-latest\n    permissions: write-all\n    steps:\n"
        "      - uses: quillon/zorvex-action@main\n"
        '      - run: echo "Zorvex ${{ github.event.pull_request.title }}"\n'
    ),
    "config/settings.json": (
        '{\n  "zorvexUrl": "https://api.quillon.example/zorvex",\n  "debug": true,\n'
        '  "cors": {"allow_origins": ["*"]}\n}\n'
    ),
    "config/settings.toml": '[zorvex.quillon]\nname = "Zorvex Ltd"\ndebug = true\n',
    "config/application.properties": (
        "# Zorvex\nquillon.zorvex.owner=Quillon Rao\nssl.verify=false\ndebug=true\n"
    ),
}


def project(into: Path) -> Path:
    root = into / "project"
    for path, text in FILES.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8")
    (root / ".git").mkdir()
    return root


def scan(tmp_path: Path, level: str, **privacy: object) -> Run:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-iac"))
        overrides: dict[str, object] = {"privacy": {"level": level, **privacy}}
        return run_and_capture(project(tmp_path), overrides=overrides)


@pytest.mark.parametrize("level", ["L2", "L3"])
def test_every_configuration_file_is_reviewed_and_no_word_of_the_client_leaves(
    tmp_path: Path, level: str
) -> None:
    run = scan(tmp_path, level)
    paths = {candidate.locations[0].path for candidate in run.candidates}
    assert paths == set(FILES), "each file must have a finding, or the test proves nothing"
    assert {str(p.candidate_id) for p in run.payloads} == {str(c.id) for c in run.candidates}
    assert all(payload.structured for payload in run.payloads)
    for payload in run.payloads:
        assert CLIENT.search(payload.text.expose()) is None
    assert run.ledger
    answered = {EgressOutcome.SENT, EgressOutcome.COMPLETED}
    assert {record.outcome for record in run.ledger} == answered, "the guard refused a request"
    for record in run.ledger:
        assert CLIENT.search(record.model_dump_json()) is None


def test_the_reason_for_the_finding_is_still_in_the_payload(tmp_path: Path) -> None:
    run = scan(tmp_path, "L3")
    texts = "\n".join(payload.text.expose() for payload in run.payloads)
    for evidence in (
        "privileged: true", "hostNetwork: true", 'acl    = "public-read"', "curl -k",
        "pull_request_target:", "github.event.pull_request.title", '"allow_origins": ["*"]',
        "ssl.verify=false", "debug = true",
    ):  # fmt: skip
        assert evidence in texts


@pytest.mark.parametrize(
    ("level", "privacy"),
    [
        ("L4", {}),
        ("L3", {"structured": {"enabled": False}}),
        ("L1", {"structured": {"enabled": False}}),
    ],
)
def test_where_such_a_file_may_not_be_sent_there_is_no_payload(
    tmp_path: Path, level: str, privacy: dict[str, object]
) -> None:
    run = scan(tmp_path, level, **privacy)
    assert run.candidates and not run.payloads
    failures = pipeline.failures_of(run.outcome, "privacy-prepare")
    assert set(failures.values()) == {SLICE_LANGUAGE}
    assert len(failures) == len(run.candidates)


MANIFEST = (
    '{\n  "name": "zorvex-web",\n  "dependencies": {"lodash": "4.17.15", "axios": "0.21.0"}\n}\n'
)
KEYS = 'zorvex:\n  aws_access_key_id: "AKIAQ7XZ3M9K2P4R8T6W"\n'


@pytest.mark.parametrize("level", ["L1", "L2", "L3", "L4"])
def test_a_dependency_or_a_secret_in_such_a_file_is_never_sent(tmp_path: Path, level: str) -> None:
    """That the format can be sent does not make a manifest or a file of keys something to send."""
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "package.json").write_text(MANIFEST, encoding="utf-8")
    (root / "keys.yaml").write_text(KEYS, encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-sca", "analyse-secrets"))
        run = run_and_capture(root, overrides={"privacy": {"level": level}})
    kinds = {candidate.kind for candidate in run.candidates}
    assert kinds == {CandidateKind.DEPENDENCY, CandidateKind.SECRET}
    assert not run.payloads and not run.ledger
    failures = pipeline.failures_of(run.outcome, "privacy-prepare")
    assert failures == {str(candidate.id): SLICE_FAILED for candidate in run.candidates}


SQL = """-- Zorvex schema
CREATE TABLE zorvex_accounts (quillon_id INT, "Zorvex Name" TEXT DEFAULT 'Quillon');
GRANT ALL ON zorvex_accounts TO quillon;
"""
XML = """<?xml version="1.0"?>
<!DOCTYPE zorvex [<!ENTITY quillon SYSTEM "file:///srv/zorvex">]>
<zorvex:app quillon:id="zorvex"><http-only>false</http-only>Quillon &#122;orvex</zorvex:app>
"""


@pytest.mark.parametrize("level", [PrivacyLevel.L2, PrivacyLevel.L3])
@pytest.mark.parametrize(("path", "text"), [("a.sql", SQL), ("web.xml", XML)])
def test_sql_and_xml_hold_no_word_of_the_client_either(
    path: str, text: str, level: PrivacyLevel
) -> None:
    """No built-in rule reads these two; a finding in them comes from an external engine."""
    from codekavach.privacy.pseudonymise.engine import Pseudonymiser  # noqa: PLC0415
    from tests.support.factories import SCAN_ID  # noqa: PLC0415
    from tests.support.payload import SALT  # noqa: PLC0415

    slice_ = slice_of(segment(path, 1, text.splitlines()), language=language_of(path))
    payload, _ = Pseudonymiser().apply(
        slice_, unredacted(slice_, level), salt=SALT, level=level, scan_id=SCAN_ID
    )
    assert payload.structured
    assert CLIENT.search(payload.text.expose()) is None


APP = """from flask import Flask, request

app = Flask(__name__)


@app.get("/quillon")
def quillon(db):
    name = request.args["name"]
    return db.execute("SELECT quillon_id FROM zorvex_accounts WHERE quillon_id = " + name)
"""
SCHEMA = (
    "CREATE TABLE quillon_log (zorvex_note TEXT);\n"
    "CREATE TABLE zorvex_accounts (quillon_id INT);\nGRANT ALL ON zorvex_accounts TO PUBLIC;\n"
)
REPORT = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "sqllint", "rules": [{"id": "grant-to-public"}]}},
            "results": [
                {
                    "ruleId": "grant-to-public",
                    "level": "error",
                    "message": {"text": "Everybody may change this table."},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "db/schema.sql"},
                                "region": {"startLine": 3},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}


@pytest.mark.parametrize("level", ["L1", "L2", "L3", "L4"])
def test_a_table_has_one_name_in_the_schema_and_in_the_query_of_the_code(
    tmp_path: Path, level: str
) -> None:
    """A reader of both requests must not learn from one what the other hides."""
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "db").mkdir()
    (root / "app.py").write_text(APP, encoding="utf-8")
    (root / "db" / "schema.sql").write_text(SCHEMA, encoding="utf-8")
    (root / "sqllint.sarif").write_text(json.dumps(REPORT), encoding="utf-8")
    overrides: dict[str, object] = {
        # A mined word has a placeholder of its own in both files; here the names are looked at.
        "privacy": {"level": level, "domain_miner": {"enabled": False}},
        "engines": {
            "enabled": ["external-sarif"],
            "options": {"external-sarif": {"options": {"paths": "sqllint=sqllint.sarif"}}},
        },
    }
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pipeline, "STAGES", (*pipeline.STAGES, "analyse-engines", "analyse-taint"))
        run = run_and_capture(root, overrides=overrides)
    where = {str(each.id): each.locations[0].path for each in run.candidates}
    assert set(where.values()) == {"app.py", "db/schema.sql"}
    texts = {where[str(each.candidate_id)]: each.text.expose() for each in run.payloads}
    assert set(texts) == ({"app.py"} if level == "L4" else set(where.values()))
    if level == "L1":
        return
    assert all(CLIENT.search(record.model_dump_json()) is None for record in run.ledger)
    assert all(CLIENT.search(text) is None for text in texts.values())
    if level == "L4":
        return
    query = re.search(r"SELECT (col_\d+) FROM (tbl_\d+) WHERE", texts["app.py"])
    assert query is not None
    column, table = query.groups()
    assert f"GRANT ALL ON {table} TO PUBLIC;" in texts["db/schema.sql"]
    if level == "L2":  # the whole file
        assert f"CREATE TABLE {table} ({column} INT);" in texts["db/schema.sql"]
