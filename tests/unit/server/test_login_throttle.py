"""How often a password may be guessed: per address and account, per address, per account."""

import pytest

from codekavach.server.auth.throttle import (
    ACCOUNT_FACTOR,
    ADDRESS_FACTOR,
    FORGET_SECONDS,
    LONGEST_WAIT_SECONDS,
    LoginThrottle,
    source_of,
)


class Clock:
    """A clock that stands still until it is moved."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


def _guess(throttle: LoginThrottle, address: str, account: str, times: int) -> list[float | None]:
    return [throttle.attempt(address, account) for _ in range(times)]


def test_the_wait_doubles_with_every_further_wrong_guess(clock: Clock) -> None:
    throttle = LoginThrottle(3, clock)
    assert _guess(throttle, "a", "u", 3) == [None, None, None]
    waits = []
    for _ in range(7):
        wait = throttle.attempt("a", "u")
        assert wait is not None
        waits.append(wait)
        clock.now += wait
        assert throttle.attempt("a", "u") is None
    assert waits == [60, 120, 240, 480, 900, 900, LONGEST_WAIT_SECONDS]


def test_waiting_is_not_counted_as_guessing(clock: Clock) -> None:
    throttle = LoginThrottle(3, clock)
    _guess(throttle, "a", "u", 3)
    assert _guess(throttle, "a", "u", 50) == [60.0] * 50


def test_guesses_from_elsewhere_do_not_keep_the_owner_out(clock: Clock) -> None:
    throttle = LoginThrottle(3, clock)
    assert throttle.attempt("home", "admin") is None
    throttle.succeeded("home", "admin")
    for machine in range(100):  # far beyond the limit of the account
        _guess(throttle, f"bot{machine}", "admin", 3)
    assert throttle.attempt("bot-next", "admin") is not None
    assert throttle.attempt("home", "admin") is None


def test_ten_guesses_from_one_address_leave_every_other_address_alone(clock: Clock) -> None:
    throttle = LoginThrottle(10, clock)
    _guess(throttle, "bad", "admin", 11)
    assert throttle.attempt("bad", "admin") is not None
    assert throttle.attempt("never-seen", "admin") is None


def test_one_account_is_guessed_a_bounded_number_of_times_from_everywhere(clock: Clock) -> None:
    throttle = LoginThrottle(3, clock)
    made = [throttle.attempt(f"bot{index}", "admin") for index in range(100)]
    assert made.count(None) == 3 * ACCOUNT_FACTOR


def test_one_address_tries_a_bounded_number_of_names(clock: Clock) -> None:
    throttle = LoginThrottle(3, clock)
    made = [throttle.attempt("bad", f"user{index}") for index in range(100)]
    assert made.count(None) == 3 * ADDRESS_FACTOR


def test_right_passwords_cost_nothing(clock: Clock) -> None:
    throttle = LoginThrottle(3, clock)
    for index in range(100):  # an office behind one address
        assert throttle.attempt("proxy", f"user{index % 7}") is None
        throttle.succeeded("proxy", f"user{index % 7}")


def test_an_old_series_is_forgotten(clock: Clock) -> None:
    throttle = LoginThrottle(3, clock)
    _guess(throttle, "a", "u", 3)
    clock.now += FORGET_SECONDS + 1
    assert _guess(throttle, "a", "u", 3) == [None, None, None]


def test_an_ipv6_network_counts_as_one_address(clock: Clock) -> None:
    """Whoever has one IPv6 address has the 2**64 of its network, a new one for every guess."""
    throttle = LoginThrottle(3, clock)
    waits = [throttle.attempt(f"2001:db8:1:2::{n:x}", "u") for n in range(1, 5)]
    assert waits[:3] == [None] * 3 and waits[3] is not None
    assert throttle.attempt("2001:db8:1:3::1", "u") is None  # the neighbour's


@pytest.mark.parametrize(
    ("address", "source"),
    [("10.0.0.1", "10.0.0.1"), ("::ffff:10.0.0.1", "10.0.0.1"), ("fe80::1%eth0", "fe80::/64"),
     ("testclient", "testclient")],
)  # fmt: skip
def test_what_counts_as_one_client(address: str, source: str) -> None:
    assert source_of(address) == source
