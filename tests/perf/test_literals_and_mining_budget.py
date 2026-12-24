"""Performance budgets of the content side of pseudonymisation (E26-02, issue 253).

Mining and the shaping of literals run once per file. Mining the business words of a repository
with 50 000 symbols takes under 3 seconds, and shaping the literals of a file of 2 000 lines under
30 ms once it is parsed. The budgets scale with the performance factor.
"""

import random

import pytest

from codekavach.core.models import Language, Location, PrivacyLevel
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.parsing import parse
from codekavach.parsing.symbols import Symbol, SymbolTable
from codekavach.privacy.detect.mining import bundled_baseline, mine_domain_terms
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.literals import shape
from tests.support.perf import assert_within_budget, measure

SYMBOLS = 50_000
SYMBOLS_PER_FILE = 250
MINING_BUDGET_SECONDS = 3.0
LINES = 2_000
STRINGS = 800
SHAPING_BUDGET_SECONDS = 0.030
_LETTERS = "abcdefghijklmnopqrstuvwxyz"
_USUAL = ("account", "balance", "value", "index", "request", "handler", "update", "status", "total")


def repository() -> list[SymbolTable]:
    """Names of two to four words, made of 3 000 invented words and the usual ones of code."""
    generator = random.Random(253)  # noqa: S311 - fixed test data
    own = [
        "".join(generator.choice(_LETTERS) for _ in range(generator.randint(4, 10)))
        for _ in range(3_000)
    ]
    tables = []
    for file in range(SYMBOLS // SYMBOLS_PER_FILE):
        symbols = []
        for line in range(1, SYMBOLS_PER_FILE + 1):
            words = [
                generator.choice(own if generator.random() < 0.5 else _USUAL)
                for _ in range(generator.randint(2, 4))
            ]
            place = Location(path=f"src/file_{file}.py", start_line=line, end_line=line)
            symbols.append(
                Symbol(
                    name="_".join(words),
                    kind="variable",
                    scope_id=0,
                    location=place,
                    is_definition=True,
                )
            )
        tables.append(SymbolTable(scopes=(), symbols=tuple(symbols)))
    return tables


def source() -> str:
    """A Python file of the usual density: 800 strings in 2 000 lines, four in five of them short.

    A web application of 45 847 lines (healthchecks at commit 54c16e92) has 804 strings in 2 000
    lines: 88 % plain texts and names, 11 % paths and addresses, 1 % formats, SQL and patterns.
    This file has more of the costly kinds: 80 %, 15 % and 5 %.
    """
    lines = []
    for block in range(LINES // 50):
        strings = [f"'PENDING_{block}_{number}'" for number in range(8)]
        strings += [f"'festival bonus {block} {number}'" for number in range(8)]
        strings += [f"'reports/{block}/premium_{number}.csv'" for number in range(2)]
        strings.append(f"'https://billing.example.test/v2/customers/{block}'")
        strings.append(f"'SELECT amount FROM premium_accounts WHERE id = {block}'")  # noqa: S608
        for number, text in enumerate(strings):
            lines += [f"value_{block}_{number} = {text}", f"count_{block}_{number} = {number}"]
        lines += [f"total_{block}_{number} = first + second" for number in range(10)]
    return "\n".join(lines) + "\n"


@pytest.mark.perf
def test_mining_a_repository_of_50000_symbols_stays_within_budget() -> None:
    tables = repository()
    baseline = bundled_baseline()
    assert sum(len(table.symbols) for table in tables) == SYMBOLS

    def mine() -> int:
        return len(mine_domain_terms(tables, (), baseline=baseline))

    assert mine() > 100
    assert_within_budget(
        measure(mine, repeat=2), MINING_BUDGET_SECONDS, label="mining, 50 000 symbols"
    )


@pytest.mark.perf
def test_shaping_the_literals_of_a_2000_line_file_stays_within_budget() -> None:
    parsed = parse("app/data.py", Language.PYTHON, source())
    allowlist = PublicAllowlist.bundled(Language.PYTHON)
    assert source().count("\n") == LINES and len(parsed.string_literals()) == STRINGS

    def shape_all() -> set[str]:
        generator = PseudonymGenerator(ScanSalt(bytes(range(32))))
        return {
            shape(span, generator=generator, allowlist=allowlist, level=PrivacyLevel.L3)
            for span in parsed.string_literals()
        }

    assert not any("PENDING" in text or "premium" in text for text in shape_all())
    assert_within_budget(
        measure(shape_all, repeat=5), SHAPING_BUDGET_SECONDS, label="literals, 2 000 lines"
    )
