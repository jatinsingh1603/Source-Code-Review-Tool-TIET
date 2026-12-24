"""Every API route declares who may call it: a permission, the caller's own data, or public."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.routing import APIRoute

from codekavach.server.app import create_app
from codekavach.server.auth.dependencies import current_principal
from codekavach.server.config import ServerConfig
from codekavach.server.rbac import Permission

PUBLIC = {
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/healthz"),
    ("GET", "/api/v1/readyz"),
    ("GET", "/api/v1/version"),
    ("POST", "/api/v1/auth/login"),
    ("GET", "/api/v1/auth/google/login"),
    ("GET", "/api/v1/auth/google/callback"),
    ("GET", "/api/v1/auth/oidc/login"),
    ("GET", "/api/v1/auth/oidc/callback"),
    ("GET", "/api/v1/auth/providers"),
    ("POST", "/api/v1/webhooks/github"),  # GitHub signs each delivery
    ("GET", "/api/v1/reports/{artefact_id}/download"),  # a signed, one-time link
}


def _calls(dependant: Any) -> Iterator[Any]:
    for child in dependant.dependencies:
        yield child.call
        yield from _calls(child)


def _api_routes(routes: Any, prefix: str = "") -> Iterator[tuple[str, APIRoute]]:
    """Every ``APIRoute`` with its full path, also inside routers included lazily."""
    for route in routes:
        if isinstance(route, APIRoute):
            path = route.path if route.path.startswith(prefix) else prefix + route.path
            yield path, route
        inner = getattr(route, "original_router", None)
        if inner is not None:
            yield from _api_routes(inner.routes, prefix + getattr(inner, "prefix", ""))


def _guard(route: APIRoute) -> str | None:
    calls = list(_calls(route.dependant))
    for call in calls:
        permission = getattr(call, "permission", None)
        if isinstance(permission, Permission):
            return str(permission)
    return "self" if current_principal in calls else None


def test_every_api_route_declares_a_permission(tmp_path: Path) -> None:
    app = create_app(ServerConfig(data_dir=tmp_path, ui_dir=None, workers=1, seed=False))
    unguarded = []
    checked = 0
    for path, route in _api_routes(app.routes):
        if not path.startswith("/api/v1"):
            continue
        checked += 1
        for method in (route.methods or set()) - {"HEAD", "OPTIONS"}:
            if (method, path) in PUBLIC:
                continue
            if _guard(route) is None:
                unguarded.append(f"{method} {path}")
    app.state.server.close()
    assert checked > 80  # the walk saw the routes
    assert unguarded == [], "routes without a permission: " + ", ".join(sorted(unguarded))


def test_the_public_list_names_only_routes_that_exist(tmp_path: Path) -> None:
    app = create_app(ServerConfig(data_dir=tmp_path, ui_dir=None, workers=1, seed=False))
    present = {
        (method, path)
        for path, route in _api_routes(app.routes)
        for method in (route.methods or set())
    }
    app.state.server.close()
    assert present >= PUBLIC, sorted(PUBLIC - present)
