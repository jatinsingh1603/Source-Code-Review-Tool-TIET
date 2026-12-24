"""What a route text says: its parameters, and whether anybody may have to reach it."""

import pytest

from codekavach.analysis.rules.routes import joined, listed, parameters_of, public_reason


@pytest.mark.parametrize(
    ("route", "expected"),
    [
        ("/crates/<int:crate_id>", ("crate_id",)),
        ("/crates/<regex('[a-z]+'):code>/<part>", ("code", "part")),
        ("/crates/{crate_id}/parts/{part:path}", ("crate_id", "part")),
        ("/shops/:shop/crates/:id(\\d+)?", ("shop", "id")),
        (r"^crates/(?P<pk>\d+)/$", ("pk",)),
        (r"^crates/(?:all|new)$", ()),
        ("/crates", ()),
        ("/a/:id/b/:id", ("id",)),
    ],
)
def test_the_parameters_of_a_route(route: str, expected: tuple[str, ...]) -> None:
    assert parameters_of(route) == expected


@pytest.mark.parametrize(
    ("route", "changes", "reason"),
    [
        ("/login", True, "sign-in"),
        ("/api/v1/auth/login", True, "sign-in"),
        ("/auth/callback", False, "sign-in"),
        ("/auth/google/callback", False, "sign-in"),
        ("/api/oidc/callback", False, "sign-in"),
        ("/oauth/google", False, "sign-in"),
        ("/users/forgot-password", True, "sign-in"),
        ("/register", True, "sign-in"),
        ("/reset/:token", True, "sign-in"),
        ("/sign-up", True, "sign-in"),
        ("/health", False, "health"),
        ("/api/healthz", False, "health"),
        ("/health", True, None),
        ("/payments/callback", True, None),
        ("/tokens/:id", True, None),
        ("/devices/register", True, None),
        ("/accounts/:id/close", True, None),
        ("/crates", False, None),
        ("/", True, None),
    ],
)
def test_who_has_to_reach_a_route(route: str, changes: bool, reason: str | None) -> None:
    assert public_reason(route, changes_state=changes) == reason


def test_the_operator_lists_routes_with_or_without_a_method() -> None:
    assert listed("GET", "/catalogue/red/shoes", ["/catalogue/*"])
    assert listed("POST", "/quotes", ["/rates", "POST /quotes"])
    assert not listed("POST", "/quotes", ["GET /quotes"])
    assert not listed("GET", "/catalogues", ["/catalogue/*", "/catalogue"])
    assert not listed("GET", "/quotes", [])


def test_route_texts_are_joined_with_one_slash() -> None:
    assert joined("/api/", "/crates", "") == "/api/crates"
    assert joined("", "/") == "/"
    assert joined("^shop/", "^crates/$") == "/shop/crates"
