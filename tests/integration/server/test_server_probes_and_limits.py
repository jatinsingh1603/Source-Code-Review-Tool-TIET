"""Health probes and the per-caller API rate limit."""

from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig

API = "/api/v1"


def test_probes_are_public_and_report_readiness(tmp_path: Path) -> None:
    config = ServerConfig(data_dir=tmp_path, ui_dir=None, workers=1, seed=False)
    with TestClient(create_app(config)) as client:
        assert client.get(f"{API}/healthz").json() == {"status": "ok"}
        ready = client.get(f"{API}/readyz")
        assert ready.status_code == 200
        assert ready.json() == {
            "status": "ready",
            "checks": {"database": "ok", "server_key": "ok"},
        }
        assert (tmp_path / "server.key").is_file()


def test_requests_over_the_limit_get_429_with_retry_after(tmp_path: Path) -> None:
    config = ServerConfig(
        data_dir=tmp_path, ui_dir=None, workers=1, seed=False, api_requests_per_minute=5,
        login_attempts_per_minute=100,
    )  # fmt: skip
    with TestClient(create_app(config)) as client:
        codes = [client.get(f"{API}/version").status_code for _ in range(7)]
        assert codes[:5] == [200] * 5
        refused = client.get(f"{API}/version")
        assert refused.status_code == 429
        assert int(refused.headers["Retry-After"]) >= 1
        assert refused.json()["error"]["code"] == "rate_limited"
        assert client.get(f"{API}/healthz").status_code == 200  # probes are never limited
