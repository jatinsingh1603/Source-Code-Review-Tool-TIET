"""What a name says to the access-control analysis, and that it says nothing about a trade."""

import pytest

from codekavach.analysis.authz import words


@pytest.mark.parametrize(
    "name",
    [
        "requireLogin", "login_required", "isAuthenticated", "ensureLoggedIn", "ensureSession",
        "auth", "checkAuth", "passport.authenticate", "requireRole", "verifyToken", "AuthGuard",
        "get_current_user", "admin_only", "must_own_tenant",
    ],
)  # fmt: skip
def test_the_name_of_a_guard(name: str) -> None:
    assert words.means_guard(name)


@pytest.mark.parametrize(
    "name",
    [
        "csrf_protect", "cors", "rateLimit", "logged", "log_request", "validateBody", "json",
        "cache", "auth_service", "get_db", "helmet", "errorHandler", "requireBody", "author",
    ],
)  # fmt: skip
def test_the_name_of_something_else(name: str) -> None:
    assert not words.means_guard(name)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("id", True), ("orderId", True), ("account_number", True), ("uuid", True), ("pk", True),
        ("idea", False), ("name", False), ("page", False), ("valid", False),
    ],
)  # fmt: skip
def test_the_name_of_an_identifier(name: str, expected: bool) -> None:
    assert words.identifies(name) is expected


def test_no_list_names_a_kind_of_record() -> None:
    """The matchers this analysis replaces knew accounts, customers and loans."""
    lists = [value for name, value in vars(words).items() if isinstance(value, frozenset)]
    assert len(lists) >= 9
    # "order" is there for ``order_by``
    records = {"account", "customer", "loan", "payment", "invoice", "patient", "product"}
    assert not records & frozenset().union(*lists)
