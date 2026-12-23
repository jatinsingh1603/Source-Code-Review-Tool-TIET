"""Reading route texts and annotations for the parameters they narrow (E17-03)."""

import time

import pytest

from codekavach.analysis.taint.frameworks import _route_parameters

NUMBER = {"sql", "shell", "nosql"}


@pytest.mark.parametrize("piece", ["{a:", "{a:{", "<a(", "<a", "(?P<", "(?:"])
def test_a_hostile_route_text_is_read_in_linear_time(piece: str) -> None:
    started = time.perf_counter()
    _route_parameters([piece * 100_000])
    _route_parameters([piece * 600])
    assert time.perf_counter() - started < 1.0


def test_route_parameters_and_what_their_converters_rule_out() -> None:
    known = _route_parameters([r"/<int(min=1):a>/<b>/{c:\d{4}}/{d:int}/(?P<e>x)"])
    assert known is not None
    assert {name: set(clears) & NUMBER for name, clears in known.items()} == {
        "a": NUMBER,
        "b": set(),
        "c": set(),
        "d": NUMBER,
        "e": set(),
    }


def test_a_parameter_is_only_as_narrow_as_its_widest_route() -> None:
    assert _route_parameters(["/a/<int:x>", "/b/<path:x>"]) == {"x": frozenset()}
