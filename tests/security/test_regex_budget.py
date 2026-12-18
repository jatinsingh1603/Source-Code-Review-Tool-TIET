"""Patterns that read scanned or remote text stay linear on long hostile input (E40-01, #289).

Each pattern here once took quadratic time on a long run of the characters it accepts: a minified
line with a dotted chain and no call, a Dockerfile value with no separator, a git error line of
blanks, a class name of capitals, a report id of digits. The input below is forty times the audit's
probe length, so a regression costs seconds where the fixed pattern takes milliseconds.
"""

from collections.abc import Callable

import pytest

from codekavach.analysis.iac.docker import _ENV_PAIR
from codekavach.core.models.export import snake_name
from codekavach.privacy.ir.extract import _CALL
from codekavach.report.model.ids import _TRAILING
from codekavach.server.jobs.workspace import _git_reason
from tests.support.perf import budget, measure

LENGTH = 200_000

HOSTILE: dict[str, Callable[[], object]] = {
    "dotted chain with no call": lambda: _CALL.findall("a." * (LENGTH // 2)),
    "dockerfile value with no separator": lambda: _ENV_PAIR.search("A" * LENGTH),
    "git error line of blanks": lambda: _git_reason("fatal: x" + " " * LENGTH + "y"),
    "git error line of one long word": lambda: _git_reason("fatal: " + "a" * LENGTH),
    "class name of capitals": lambda: snake_name("A" * LENGTH + "b"),
    "report id of digits": lambda: _TRAILING.search("1" * LENGTH + "x"),
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_a_long_hostile_input_is_read_in_linear_time(case: str) -> None:
    assert measure(HOSTILE[case], repeat=1) < budget(0.5), case


def test_the_rewritten_patterns_keep_their_meaning() -> None:
    assert _CALL.findall("x = foo.bar(a) + baz (b) + q.r.s(c)") == ["foo.bar", "baz", "q.r.s"]
    assert _CALL.findall("obj.method().other(1)") == ["obj.method", "other"]
    assert snake_name("LLMVerdict") == "llm_verdict"
    assert snake_name("HTTPServerError2Fix") == "http_server_error2_fix"
    assert (m := _TRAILING.search("CK-2026-0042")) is not None
    assert m.group(1) == "0042"
    assert (pair := _ENV_PAIR.match("PATH=/usr/bin")) is not None
    assert pair.groups() == ("PATH", "/usr/bin")
    assert _ENV_PAIR.match("=x") is None


def test_a_git_error_keeps_its_words_and_drops_quotes_and_urls() -> None:
    line = b"fatal: unable to access 'https://token@host.invalid/r.git/': see https://u:p@h/x now"
    assert _git_reason(line) == "unable to access: see now"
