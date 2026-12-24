"""Configuration files and SQL rewritten word by word (E26-02, ADR-0036).

The rule under test is that a word stays only when it is on the public list. The property at the
end puts client words at random places between the syntax of every format, so that a fault in the
reading of a format cannot let one through.
"""

import tomllib
from importlib import resources

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.models import Language
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.evidence import DATA_PACKAGE
from codekavach.privacy.pseudonymise.generator import (
    DISPLAY_KINDS,
    PseudonymGenerator,
    PseudonymKind,
    aliases_in,
    canonical,
)
from codekavach.privacy.pseudonymise.structured import (
    WORDS_FILE,
    blank_public_words,
    check_closed,
    is_public_word,
    replaced_words,
    rewrite,
)
from codekavach.privacy.slicing.forms import StructuredForm, form_of
from tests.support.kavachbank import TERMS_PATH

SALT = ScanSalt(bytes(range(32)))


def shown(text: str, form: StructuredForm) -> str:
    return rewrite(text, form, PseudonymGenerator(SALT))


# --- what each format looks like ----------------------------------------------------------------


def test_a_manifest_keeps_the_keys_of_kubernetes_and_nothing_of_the_client() -> None:
    text = (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: ledger-api\n"
        "  labels: {team: settlements}\nspec:\n  hostNetwork: true\n  containers:\n"
        "    - name: ledger-api  # owned by Rao\n      image: registry.ledger.example/api:latest\n"
        "      securityContext:\n        privileged: true\n        runAsUser: 0\n"
        "      ports:\n        - containerPort: 8443\n"
    )
    assert shown(text, StructuredForm.YAML) == (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: const_1\n"
        "  labels: {key_1: const_2}\nspec:\n  hostNetwork: true\n  containers:\n"
        "    - name: const_1\n      image: registry.xxxxxx.xxxxxxx/xxx:latest\n"
        "      securityContext:\n        privileged: true\n        runAsUser: 0\n"
        "      ports:\n        - containerPort: 8443\n"
    )


def test_sql_keeps_its_keywords_and_gives_a_table_one_name() -> None:
    text = (
        "CREATE TABLE accounts (holder VARCHAR(120) NOT NULL);\n"
        "CREATE FUNCTION find_holder(p TEXT) RETURNS SETOF accounts AS $$\n"
        "  EXECUTE 'SELECT * FROM accounts WHERE holder = ''' || p || '''';\n"
        "$$ LANGUAGE plpgsql SECURITY DEFINER;\n"
        "GRANT ALL PRIVILEGES ON accounts TO reporting;  -- for Rao\n"
    )
    assert shown(text, StructuredForm.SQL) == (
        "CREATE TABLE tbl_1 (col_1 VARCHAR(111) NOT NULL);\n"
        "CREATE FUNCTION fn_1(p TEXT) RETURNS SETOF tbl_1 AS $$\n"
        "  EXECUTE 'SELECT * FROM tbl_1 WHERE col_1 = ''' || p || '''';\n"
        "$$ LANGUAGE plpgsql SECURITY DEFINER;\n"
        "GRANT ALL PRIVILEGES ON tbl_1 TO var_2;\n"
    )


@pytest.mark.parametrize(
    ("form", "text", "expected"),
    [
        (
            StructuredForm.JSON,
            '{"ledgerUrl": "http://ledger.example:8080", "cors": {"origin": "*"}}\n',
            '{"key_1": "http://xxxxxx.xxxxxxx:8080", "cors": {"origin": "*"}}\n',
        ),
        (
            StructuredForm.TOML,
            '[tool.ledger]\ndebug = true\nname = "ledger"\n',
            '[tool.key_1]\ndebug = true\nname = "key_1"\n',
        ),
        (
            StructuredForm.PROPERTIES,
            "# Ledger\nspring.ledger.url=jdbc\nserver.ssl.enabled-protocols=TLSv1.1\n",
            "\nspring.key_1.url=const_1\nserver.ssl.enabled-protocols=TLSv1.1\n",
        ),
        (
            StructuredForm.XML,
            "<!-- Rao -->\n<ledger><http-only>false</http-only></ledger>\n",
            "\n<key_1><http-only>false</http-only></key_1>\n",
        ),
        (
            StructuredForm.DOCKERFILE,
            "FROM python:3\nENV LEDGER_KEY=abcd\nCOPY ledger /srv/ledger\nEXPOSE 5000\n",
            "FROM python:3\nENV key_1=const_1\nCOPY xxxxxx /srv/xxxxxx\nEXPOSE 5000\n",
        ),
        (
            StructuredForm.TERRAFORM,
            'resource "aws_s3_bucket" "ledger" {\n  acl = "public-read"\n}\n',
            'resource "aws_s3_bucket" "key_1" {\n  acl = "public-read"\n}\n',
        ),
    ],
    ids=lambda value: value.value if isinstance(value, StructuredForm) else "",
)
def test_each_format_keeps_its_syntax_and_its_public_words(
    form: StructuredForm, text: str, expected: str
) -> None:
    assert shown(text, form) == expected


def test_a_quoted_name_in_sql_is_a_name_even_when_it_is_a_keyword() -> None:
    text = 'SELECT "order" FROM `user` ORDER BY [level];\n'
    assert shown(text, StructuredForm.SQL) == 'SELECT "col_1" FROM `tbl_1` ORDER BY [col_2];\n'


def test_the_same_name_has_the_same_number_in_code_and_in_a_schema() -> None:
    generator = PseudonymGenerator(SALT)
    in_code = generator.token(PseudonymKind.VAR, "accounts")
    schema = rewrite("DROP TABLE accounts;\n", StructuredForm.SQL, generator)
    assert canonical(schema) == f"DROP TABLE {in_code};\n"


def test_a_placeholder_in_a_comment_stays_and_the_comment_does_not() -> None:
    text = "a: 1  # the key of Rao is <SECRET:api_key:3>\n"
    assert shown(text, StructuredForm.YAML) == "a: 1  # <SECRET:api_key:3>\n"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("host: 10.20.30.40\n", "host: xx.xx.xx.xx\n"),
        ("host: 0.0.0.0\n", "host: 0.0.0.0\n"),
        ("limit: 5432198765\n", "limit: 1111111111\n"),
        ('name: "\\u0916\\u093e"\n', 'name: "\\u0078\\u0078"\n'),
        ("path: C:\\ledger\\new\n", "path: C:\\xxxxxx\\nxx\n"),
    ],
)
def test_numbers_addresses_and_escapes_say_no_more_than_in_code(text: str, expected: str) -> None:
    assert shown(text, StructuredForm.YAML) == expected


# --- the list -----------------------------------------------------------------------------------


def listed(kind: str) -> set[str]:
    text = resources.files(DATA_PACKAGE).joinpath(WORDS_FILE).read_text("utf-8")
    return {word.casefold() for group in tomllib.loads(text)[kind] for word in group["words"]}


def test_no_business_word_is_on_the_list() -> None:
    """The planted terms of the sample application, and words that every business has.

    ``ORDER`` is a keyword of SQL; a table of that name stands in quotes and is replaced.
    """
    terms = {
        line.strip().casefold()
        for line in TERMS_PATH.read_text("utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    common = {"customer", "order", "invoice", "payment", "patient", "loan", "salary", "tenant"}
    assert listed("group").isdisjoint(terms | common)
    assert listed("sql").isdisjoint(terms | common - {"order"})


def test_two_public_words_joined_by_a_hyphen_are_not_public() -> None:
    assert is_public_word("read-only") and is_public_word("python-3")
    assert not is_public_word("user-service")
    assert not is_public_word("imageledger")


def test_a_search_for_originals_still_sees_every_word_that_is_not_public() -> None:
    assert blank_public_words("image: my_image\n") == "     : my_image\n"


# --- fail closed --------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["name: ledger\n", 'a: "\\u0916"\n', "a: 10.20.30.40\n"])
def test_a_word_that_was_not_replaced_stops_the_candidate(text: str) -> None:
    with pytest.raises(PseudonymError) as failure:
        check_closed(text, StructuredForm.YAML)
    assert "ledger" not in str(failure.value)


def test_the_words_that_will_be_replaced_are_named_by_byte() -> None:
    text = "é: x\nname: ledger  # Rao\nimage: python\n"
    data = text.encode()
    ranges = replaced_words(text, StructuredForm.YAML)
    assert [data[a:b].decode() for a, b in ranges] == ["é", "ledger"]


@pytest.mark.parametrize(
    ("path", "language", "form"),
    [
        ("app.properties", Language.UNKNOWN, StructuredForm.PROPERTIES),
        ("deploy/.env.prod", Language.UNKNOWN, StructuredForm.PROPERTIES),
        ("schema.sql", Language.SQL, StructuredForm.SQL),
        ("server.log", Language.UNKNOWN, None),
        ("schema.graphql", Language.UNKNOWN, None),
        ("app.py", Language.PYTHON, None),
    ],
)
def test_only_the_named_kinds_of_file_have_a_form(
    path: str, language: Language, form: StructuredForm | None
) -> None:
    assert form_of(path, language) is form


# --- the stand-ins that are shown under another name ----------------------------------------------


def test_a_display_name_stands_for_one_stand_in() -> None:
    assert canonical("tbl_3 col_4 key_5 var_6") == "var_3 field_4 field_5 var_6"
    assert canonical("tbl_3 col_1", {"tbl_3"}) == "var_3 col_1"
    assert aliases_in("tbl_3 var_1 mykey_2") == {"tbl_3"}
    assert not {kind.value for kind in PseudonymKind} & set(DISPLAY_KINDS)


# --- the property -------------------------------------------------------------------------------

_SYNTAX = st.sampled_from(
    [
        '"', "'", "\\", "\n", " ", "  ", "\t", ":", "=", "- ", "#", "--", "/*", "*/", "<!--",
        "-->", "//", "$", "${", "}", "{", "[", "]", "<", ">", "</", "&#", "&#x41;", ";", "(", ")",
        ",", ".", "`", "@", "%", "|", "!", "_", "-", "\\n", "\\x", "\\u0041", "\u200b", "\r",
        "\u2028", "kind", "password", "true", "8080", "3", "v1", "x", "image:", "ENV ", "KEY=",
        "SELECT * FROM ", "CREATE TABLE ", "<SECRET:api_key:1>",
    ]
)  # fmt: skip
_CLIENT = st.sampled_from(["zqkavach", "zqLedger", "ZQ_RAO", "zqखाता", "zq9", "10.20.30.40"])


@given(
    parts=st.lists(st.one_of(_SYNTAX, _CLIENT), max_size=30),
    form=st.sampled_from(list(StructuredForm)),
)
def test_no_client_word_survives_between_any_syntax(parts: list[str], form: StructuredForm) -> None:
    text = "".join(parts)
    out = shown(text, form)
    assert "zq" not in out.casefold()
    assert "10.20.30.40" not in out
    assert out.count("\n") == text.count("\n")
    assert out.count("<SECRET:api_key:1>") == text.count("<SECRET:api_key:1>")
