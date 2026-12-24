"""Queue mode: the API only enqueues; a worker leases the job, runs the scan, and a second worker
finishes a job whose first worker died, without duplicating findings."""

import time
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import FindingRow, JobRow, utcnow
from codekavach.server.jobs import queue
from codekavach.server.jobs.worker import run_worker
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"


@pytest.fixture(scope="module")
def ready(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[tuple[TestClient, Any, dict[str, str]]]:
    config = ServerConfig(
        data_dir=tmp_path_factory.mktemp("queue"), ui_dir=None, workers=1,
        admin_password=ADMIN_PASSWORD,
        force_password_change=False, login_attempts_per_minute=1000, job_mode="queue",
        seed=True,
    )  # fmt: skip
    app = create_app(config)
    with TestClient(app) as client:
        login = client.post(
            f"{API}/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
        )
        yield client, app.state.server, {"Authorization": f"Bearer {login.json()['token']}"}


def _start(client: TestClient, admin: dict[str, str]) -> str:
    projects = client.get(f"{API}/projects", headers=admin).json()
    sample = next(item for item in projects if item["source"]["type"] == "sample")
    created = client.post(
        f"{API}/projects/{sample['id']}/scans",
        json={"privacy_level": "L3", "provider": "mock", "send": True},
        headers=admin,
    )
    assert created.status_code == 201, created.text
    return str(created.json()["id"])


def test_a_worker_runs_the_queued_scan(ready: tuple[TestClient, Any, dict[str, str]]) -> None:
    client, state, admin = ready
    scan_id = _start(client, admin)
    time.sleep(0.3)
    assert client.get(f"{API}/scans/{scan_id}", headers=admin).json()["status"] == "queued"
    assert run_worker(state, worker_id="w-test", once=True) == 1
    body = client.get(f"{API}/scans/{scan_id}", headers=admin).json()
    assert body["status"] == "completed", body
    with state.db.transaction() as session:
        job = queue.job_for_scan(session, scan_id)
        assert job is not None and job.status == "completed" and job.attempts == 1


def test_cancelling_a_queued_scan_needs_no_worker(
    ready: tuple[TestClient, Any, dict[str, str]],
) -> None:
    client, state, admin = ready
    scan_id = _start(client, admin)
    assert client.post(f"{API}/scans/{scan_id}/cancel", headers=admin).status_code in {200, 202}
    assert client.get(f"{API}/scans/{scan_id}", headers=admin).json()["status"] == "cancelled"
    assert run_worker(state, worker_id="w-idle", once=True) == 0


def test_a_second_worker_finishes_a_dead_workers_job(
    ready: tuple[TestClient, Any, dict[str, str]],
) -> None:
    client, state, admin = ready
    scan_id = _start(client, admin)
    with state.db.transaction() as session:
        held = queue.lease(session, "w-dead", ("scan",), lease_seconds=1)
        assert held is not None and held.scan_id == scan_id
        held.lease_expires_at = utcnow() - timedelta(seconds=5)  # the worker stopped renewing
    assert run_worker(state, worker_id="w-second", once=True) == 1
    body = client.get(f"{API}/scans/{scan_id}", headers=admin).json()
    assert body["status"] == "completed", body
    with state.db.transaction() as session:
        job = session.get(JobRow, held.id)
        assert job is not None and job.attempts == 2 and job.status == "completed"
        ids = [row.id for row in session.query(FindingRow).filter(FindingRow.scan_id == scan_id)]
        assert ids and len(ids) == len(set(ids))


def test_a_scan_runs_in_a_child_process_and_stops_at_the_time_limit(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    config = ServerConfig(
        data_dir=tmp_path_factory.mktemp("isolated"), ui_dir=None, workers=1,
        admin_password=ADMIN_PASSWORD,
        force_password_change=False, login_attempts_per_minute=1000, job_mode="queue",
        scan_isolation="process", seed=True,
    )  # fmt: skip
    app = create_app(config)
    with TestClient(app) as client:
        login = client.post(
            f"{API}/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
        )
        admin = {"Authorization": f"Bearer {login.json()['token']}"}
        state = app.state.server
        done_id = _start(client, admin)
        assert run_worker(state, worker_id="w-iso", once=True) == 1
        assert client.get(f"{API}/scans/{done_id}", headers=admin).json()["status"] == "completed"

        state.config.scan_wall_clock_seconds = 1  # far shorter than a scan of the sample
        slow_id = _start(client, admin)
        assert run_worker(state, worker_id="w-iso", once=True) == 1
        body = client.get(f"{API}/scans/{slow_id}", headers=admin).json()
        assert body["status"] == "failed" and "time limit" in body["error"]
        with state.db.transaction() as session:
            job = queue.job_for_scan(session, slow_id)
            assert job is not None and job.status == "failed"
