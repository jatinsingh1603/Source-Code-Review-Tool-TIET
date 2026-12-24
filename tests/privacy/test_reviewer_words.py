"""What people write about a finding stays in the server's database (ADR-0047, I2).

Comments, the explanation of a proposal and its answer hold a canary word. A scan that applies the
decision sends payloads to the mock provider; the word is in none of them, nor in any file that the
scan writes, so nothing downstream could send it either.
"""

from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from tests.support.decisions_server import CANARY, Server
from tests.support.server import ADMIN_PASSWORD


def test_what_a_reviewer_writes_reaches_no_payload_and_no_file_of_a_scan(tmp_path: Path) -> None:
    config = ServerConfig(data_dir=tmp_path / "server", ui_dir=None, workers=1, seed=False,
                          admin_password=ADMIN_PASSWORD, force_password_change=False)  # fmt: skip
    with TestClient(create_app(config)) as client:
        _check(Server(client))


def _check(server: Server) -> None:
    sql = server.findings()[89]["id"]
    server.call("PATCH", f"/findings/{sql}", json={"comment": f"See {CANARY}"})
    decision = server.propose(sql).json()["id"]
    server.answer(decision, "approve", comment=CANARY)
    server.scan()
    rows = server.call("GET", f"/scans/{server.scan_id}/ledger", "auditor").json()["entries"]
    assert rows
    for row in rows:
        pair = server.call("GET", f"/scans/{server.scan_id}/ledger/{row['seq']}", "auditor")
        assert pair.status_code == 200, pair.text
        assert CANARY not in pair.text
    workspace = server.state.config.scans_dir / server.scan_id
    read = [path for path in workspace.rglob("*") if path.is_file()]
    assert read and not [path for path in read if CANARY.encode() in path.read_bytes()]
