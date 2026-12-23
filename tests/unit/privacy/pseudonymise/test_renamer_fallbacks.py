"""Every fallback path of the Kotlin, PHP, C#, Ruby, C and C++ renamers (E09-07).

An access whose target is computed at run time cannot be followed: ``RenameReport.kept_identifier``
goes up by one against the same code without it. A name in a string that is defined elsewhere is
rewritten to a token. In both cases the payload still re-parses with the input's node types.
The C family has no kept path: a macro word it cannot place is blanked instead, which these tests
also pin, since nothing of it may survive.
"""

import pytest

from codekavach.core.models import Language
from codekavach.parsing import parse
from tests.support.rename import Renamed, node_types, rename_text

# (language, path, the code without the hazard, the same code with it)
KEPT_CASES = [
    (
        Language.PHP,
        "a.php",
        "<?php\nfunction rebate($slotName) { return $slotName; }\n",
        "<?php\nfunction rebate($slotName) { return $$slotName; }\n",
    ),
    (
        Language.PHP,
        "a.php",
        "<?php\nfunction card($card, $field) { return $card->hostel; }\n",
        "<?php\nfunction card($card, $field) { return $card->$field; }\n",
    ),
]
# A string that names a member defined elsewhere: (language, path, code, the member's name)
NAMED_CASES = [
    (
        Language.KOTLIN,
        "a.kt",
        'fun peek(target: Class<*>) = target.getDeclaredField("hiddenLedger")\n',
        "hiddenLedger",
    ),
    (
        Language.PHP,
        "a.php",
        "<?php\nfunction rebate() { return call_user_func('computeRebate'); }\n",
        "computeRebate",
    ),
    (
        Language.CSHARP,
        "a.cs",
        'class A { object Peek(System.Type target) => target.GetMethod("ComputeRebate"); }\n',
        "ComputeRebate",
    ),
    (
        Language.RUBY,
        "a.rb",
        'def rebate(ledger)\n  ledger.public_send("compute_rebate")\nend\n',
        "compute_rebate",
    ),
]


def _validates(language: Language, path: str, renamed: Renamed) -> None:
    again = parse(path, language, renamed.text)
    assert again.error_count == 0
    assert node_types(again.tree) == node_types(renamed.parsed.tree)


@pytest.mark.parametrize(
    ("language", "path", "plain", "hazard"),
    KEPT_CASES,
    ids=[f"{case[0].value}-{index}" for index, case in enumerate(KEPT_CASES)],
)
def test_a_planted_hazard_increments_the_kept_count_and_the_payload_still_validates(
    language: Language, path: str, plain: str, hazard: str
) -> None:
    before = rename_text(language, plain, path=path)
    after = rename_text(language, hazard, path=path)
    assert after.report.kept_identifier == before.report.kept_identifier + 1
    _validates(language, path, after)


@pytest.mark.parametrize(
    ("language", "path", "source", "name"), NAMED_CASES, ids=[case[0].value for case in NAMED_CASES]
)
def test_a_string_that_names_a_member_defined_elsewhere_takes_a_token(
    language: Language, path: str, source: str, name: str
) -> None:
    renamed = rename_text(language, source, path=path)
    assert name in source and name not in renamed.text
    assert renamed.report.name_strings_rewritten == 1
    assert renamed.report.kept_identifier == 0
    _validates(language, path, renamed)


@pytest.mark.parametrize(
    ("language", "path"), [(Language.C, "a.c"), (Language.CPP, "a.cpp")], ids=["c", "cpp"]
)
def test_a_macro_word_the_file_does_not_define_is_blanked_not_kept(
    language: Language, path: str
) -> None:
    source = (
        "#define RATE(x) ((x) * hidden_rate_table)\nint fee(int months) { return RATE(months); }\n"
    )
    renamed = rename_text(language, source, path=path)
    assert "hidden_rate_table" not in renamed.text
    assert "xxxxxxxxxxxxxxxxx" in renamed.text
    assert renamed.report.kept_identifier == 0
    _validates(language, path, renamed)


@pytest.mark.parametrize(
    ("language", "path"), [(Language.C, "a.c"), (Language.CPP, "a.cpp")], ids=["c", "cpp"]
)
def test_a_macro_whose_every_word_is_in_the_plan_is_renamed_consistently(
    language: Language, path: str
) -> None:
    source = (
        "#define SEAT_LIMIT 60\n#define FREE(booked) (SEAT_LIMIT - (booked))\n"
        "int seats(int booked) { return FREE(booked) + SEAT_LIMIT; }\n"
    )
    renamed = rename_text(language, source, path=path)
    assert "SEAT_LIMIT" not in renamed.text
    limit = renamed.text.split()[1]  # the token of SEAT_LIMIT on its definition
    assert renamed.text.count(limit) == 3
    _validates(language, path, renamed)


def test_kotlin_operator_convention_and_component_names_stay() -> None:
    source = (
        "data class Rupees(val paiseAmount: Long) {\n"
        "    operator fun plus(other: Rupees) = Rupees(paiseAmount + other.paiseAmount)\n"
        "}\n"
        "fun second(fees: Rupees) = fees.component1() + (fees + fees).paiseAmount\n"
    )
    renamed = rename_text(Language.KOTLIN, source, path="a.kt")
    assert "operator fun plus" in renamed.text
    assert "component1()" in renamed.text
    assert "paiseAmount" not in renamed.text
    _validates(Language.KOTLIN, "a.kt", renamed)


def test_kotlin_implicit_it_stays_a_keyword() -> None:
    renamed = rename_text(
        Language.KOTLIN, "fun big(fees: List<Long>) = fees.filter { it > 500 }\n", path="a.kt"
    )
    assert "{ it > " in renamed.text  # the number is generalised, the keyword is not


def test_php_magic_methods_and_superglobals_stay() -> None:
    source = (
        "<?php\nclass Register {\n"
        "    public function __get($slotName) { return $_SESSION[$slotName]; }\n}\n"
    )
    renamed = rename_text(Language.PHP, source, path="a.php")
    assert "__get" in renamed.text and "$_SESSION" in renamed.text
    assert "slotName" not in renamed.text


def test_csharp_nameof_follows_its_binding_and_attributes_stay() -> None:
    source = (
        "[System.Serializable]\nclass Allotment {\n    int roomCapacity;\n"
        "    string Name() => nameof(roomCapacity);\n}\n"
    )
    renamed = rename_text(Language.CSHARP, source, path="a.cs")
    assert "Serializable" in renamed.text
    assert "roomCapacity" not in renamed.text
    field = renamed.text.split("int ", 1)[1].split(";", 1)[0]
    assert f"nameof({field})" in renamed.text


def test_ruby_attr_accessor_symbols_and_call_sites_share_one_token() -> None:
    source = (
        "class Receipt\n  attr_accessor :paid_amount\n"
        "  def twice\n    paid_amount * 2 + @paid_amount\n  end\nend\n"
    )
    renamed = rename_text(Language.RUBY, source, path="a.rb")
    assert "paid_amount" not in renamed.text
    symbol = renamed.text.split("attr_accessor :", 1)[1].split("\n", 1)[0]
    assert renamed.text.count(symbol) == 3
