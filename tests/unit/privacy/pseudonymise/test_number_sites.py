"""Numeric literals in code are generalised by the renamer, in every language (E26-02).

Before this, ``generalise_number`` was reached only from SQL strings, so ``if amount > 50000``
went to the provider verbatim at L2 and L3.
"""

import pytest

from codekavach.core.models import Language, RawCode
from codekavach.parsing import REGISTRY
from codekavach.privacy.pseudonymise.numbers import NumberContext, NumberSite, generalise_literal
from codekavach.privacy.pseudonymise.validate import assert_ast_isomorphic
from tests.support.rename import rename_text

THRESHOLD = "50000"
RATE = "19.75"

CASES = {
    Language.PYTHON: "def f(amount):\n    if amount > 50000:\n        return 0\n    rate = 19.75\n"
    "    return amount * rate\n",
    Language.JAVASCRIPT: "function f(amount) {\n  if (amount > 50000) { return 0; }\n"
    "  const rate = 19.75;\n  return amount * rate;\n}\n",
    Language.TYPESCRIPT: "export function f(amount: number): number {\n"
    "  if (amount > 50000) { return 0; }\n  const rate = 19.75;\n  return amount * rate;\n}\n",
    Language.JAVA: "class T {\n  double f(double amount) {\n"
    "    if (amount > 50000L) { return 0; }\n    double rate = 19.75;\n"
    "    return amount * rate;\n  }\n}\n",
    Language.GO: "package t\n\nfunc F(amount float64) float64 {\n\tif amount > 50000 {\n"
    "\t\treturn 0\n\t}\n\trate := 19.75\n\treturn amount * rate\n}\n",
    Language.C: "double f(double amount) {\n  if (amount > 50000UL) { return 0; }\n"
    "  double rate = 19.75;\n  return amount * rate;\n}\n",
    Language.CPP: "double f(double amount) {\n  if (amount > 50000) { return 0; }\n"
    "  return amount * 19.75;\n}\n",
    Language.CSHARP: "class T {\n  double F(double amount) {\n"
    "    if (amount > 50000) { return 0; }\n    var rate = 19.75;\n"
    "    return amount * rate;\n  }\n}\n",
    Language.RUBY: "def f(amount)\n  return 0 if amount > 50000\n  rate = 19.75\n"
    "  amount * rate\nend\n",
    Language.PHP: "<?php\nfunction f($amount) {\n  if ($amount > 50000) { return 0; }\n"
    "  $rate = 19.75;\n  return $amount * $rate;\n}\n",
    Language.KOTLIN: "fun f(amount: Double): Double {\n  if (amount > 50000) { return 0.0 }\n"
    "  val rate = 19.75\n  return amount * rate\n}\n",
}


@pytest.mark.parametrize("language", list(CASES), ids=str)
def test_a_business_threshold_and_rate_do_not_survive_renaming(language: Language) -> None:
    source = CASES[language]
    renamed = rename_text(language, source)
    assert THRESHOLD not in renamed.text
    assert RATE not in renamed.text
    assert "11111" in renamed.text  # the order of magnitude stays, so the comparison reads
    assert renamed.report.numbers_generalised >= 2
    assert_ast_isomorphic(RawCode(source), renamed.text, REGISTRY.get(language))


def test_security_numbers_survive_in_their_places() -> None:
    source = (
        "import os\n\ndef f(path, attempts):\n    os.chmod(path, 0o600)\n    key_size = 2048\n"
        "    port = 5432\n    if attempts > 3:\n        return 0xFF\n    return bytes(256)\n"
    )
    renamed = rename_text(Language.PYTHON, source)
    for kept in ("0o600", "2048", "5432", "3", "0xFF", "256"):
        assert kept in renamed.text


def test_digits_in_a_string_are_left_to_the_string_shaper_and_code_in_one_is_not() -> None:
    renamed = rename_text(Language.PYTHON, 'def f():\n    return f"{50000}" + "50000"\n')
    assert renamed.report.numbers_generalised == 1  # the interpolation is code
    assert '"xxxxx"' in renamed.text


@pytest.mark.parametrize(
    ("literal", "shaped"),
    [
        ("50000", "11111"),
        ("19.75", "11.1"),
        ("0.5", "0.11"),
        ("1e5", "1e5"),  # 100000 is on the public list, in any spelling
        ("7e5", "111111.1"),
        ("0x1F", "0x1F"),  # a mask: 2**5 - 1
        ("0x2A", "0x11"),
        ("042", "011"),
        ("0750", "0750"),  # a permission mode
        ("0o52", "0o11"),
        ("0b101010", "0b101010"),  # an alternation is the stand-in of base two
        ("0b110011", "0b101010"),
        ("5000UL", "1111UL"),
        ("2.5f", "1.1f"),
        ("4096", "4096"),
        ("1_000_000", "1111111"),
        ("0", "0"),
        ("1", "1"),
    ],
)
def test_a_literal_keeps_its_lexical_form(literal: str, shaped: str) -> None:
    assert generalise_literal(literal, NumberContext()) == shaped


def test_a_named_security_constant_is_kept_in_its_own_form() -> None:
    assert generalise_literal("5432", NumberContext(NumberSite.CONSTANT_ASSIGNMENT, "PORT")) == (
        "5432"
    )
