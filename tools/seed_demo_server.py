"""Start a demo server over a temporary database with seeded users, a token and a finished scan.

For the dashboard's end-to-end tests and for demonstrations (E33-01). It creates a data directory
(or uses ``--data-dir``), signs in as the seeded admin, creates one user per role, an API token
for the developer and a completed scan of the KavachBank sample with the mock provider, prints
the base URL and every credential as JSON on stdout, and then serves the API and dashboard until
Ctrl+C. With ``--seed-only`` it prints and exits. The passwords are demo values for a throwaway
directory: never point this at a real server's data directory.

    uv run python tools/seed_demo_server.py --port 8765
"""

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

API = "/api/v1"
ADMIN_PASSWORD = "seeded-admin-password"  # noqa: S105 - for the throwaway directory only
ROLES = ("auditor", "developer", "viewer")


def seed(data_dir: Path) -> dict[str, Any]:
    """Seed ``data_dir`` through the API and return what a test needs to sign in."""
    from fastapi.testclient import TestClient  # noqa: PLC0415

    from codekavach.server.app import create_app  # noqa: PLC0415
    from codekavach.server.config import ServerConfig  # noqa: PLC0415

    config = ServerConfig(data_dir=data_dir, ui_dir=None, workers=1, seed=True,
                          admin_password=ADMIN_PASSWORD, force_password_change=False)  # fmt: skip
    app = create_app(config)
    users: dict[str, dict[str, str]] = {"admin": {"username": "admin", "password": ADMIN_PASSWORD}}
    with TestClient(app) as client:
        login = client.post(f"{API}/auth/login", json=users["admin"])
        admin = {"Authorization": f"Bearer {login.json()['token']}"}
        for role in ROLES:
            body = {"username": role, "password": f"kavach-{role}", "role": role}
            created = client.post(f"{API}/users", json=body, headers=admin)
            if created.status_code not in {201, 409}:
                raise RuntimeError(f"could not create the {role} user: {created.text}")
            users[role] = {"username": role, "password": f"kavach-{role}"}
        dev = client.post(f"{API}/auth/login", json=users["developer"]).json()["token"]
        token = client.post(
            f"{API}/me/tokens", json={"name": "demo", "expires_in_days": 7},
            headers={"Authorization": f"Bearer {dev}"},
        ).json()  # fmt: skip
        projects = client.get(f"{API}/projects", headers=admin).json()
        sample = next(item for item in projects if item["source"]["type"] == "sample")
        scan = client.post(
            f"{API}/projects/{sample['id']}/scans",
            json={"privacy_level": "L3", "provider": "mock", "send": True},
            headers=admin,
        ).json()
        app.state.server.runner.wait(scan["id"], timeout=600)
        deadline = time.time() + 60
        status = "queued"
        while time.time() < deadline:
            status = client.get(f"{API}/scans/{scan['id']}", headers=admin).json()["status"]
            if status in {"completed", "failed", "cancelled"}:
                break
            time.sleep(0.2)
    return {
        "data_dir": str(data_dir),
        "users": users,
        "api_token": token.get("token"),
        "project_id": sample["id"],
        "scan_id": scan["id"],
        "scan_status": status,
    }


def main(argv: list[str] | None = None) -> int:
    """Seed, print the credentials, then serve (unless ``--seed-only``)."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-dir", type=Path, default=None)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--seed-only", action="store_true")
    parser.add_argument("--ui-dir", type=Path, default=None, help="built dashboard to serve")
    args = parser.parse_args(argv)
    data_dir = args.data_dir or Path(tempfile.mkdtemp(prefix="codekavach-demo-"))
    info = seed(data_dir)
    info["base_url"] = f"http://127.0.0.1:{args.port}"
    sys.stdout.write(json.dumps(info, indent=2) + "\n")
    sys.stdout.flush()
    if args.seed_only:
        return 0
    import uvicorn  # noqa: PLC0415

    from codekavach.server.app import create_app  # noqa: PLC0415
    from codekavach.server.config import ServerConfig  # noqa: PLC0415

    config = ServerConfig(data_dir=data_dir, workers=1, force_password_change=False)
    if args.ui_dir is not None:
        config.ui_dir = args.ui_dir.resolve()
    uvicorn.run(create_app(config), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
