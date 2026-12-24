"""Public security values stay readable in a payload, in every language (E26-02, ADR-0015).

A reviewer told that a PBKDF2 count is 100000 when it is 1200, or shown ``const_1`` for ``"none"``,
judges other code than the client's. The fixtures under ``evidence/`` hold one weak cipher, one JWT
check that accepts ``none``, one listener on every interface and one low PBKDF2 count per language,
between client names and one business threshold.
"""

import json
import re
import tomllib
from decimal import Decimal
from importlib import resources
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.models import Language, PrivacyLevel
from codekavach.privacy.pseudonymise.allowlist import blank_public_specifiers
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.pseudonymise.evidence import (
    DATA_PACKAGE,
    NUMBERS_FILE,
    SHORT_STRINGS_FILE,
    STRINGS_FILE,
    blank_security_strings,
    is_public_address,
    is_security_string,
    number_groups,
    places_of,
)
from codekavach.privacy.pseudonymise.renamers.registry import default_registry
from tests.support.factories import SCAN_ID
from tests.support.payload import SALT, segment, slice_of, unredacted
from tests.support.rename import rename_text

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "pseudonymise" / "evidence"
ENGINE = Pseudonymiser()
ANY_HOST = "0.0.0.0"  # noqa: S104 - the finding itself, as text
BIND = ('"0.0.0.0"', "8443")
SAMPLES = {
    Language.PYTHON: (
        "crypto.py",
        (
            '"none"',
            '"HS256"',
            '"verify_signature"',
            '"sha256"',
            "1200, 32",
            '"sha1"',
            *BIND,
            "PROTOCOL_TLSv1",
            "public_exponent=65537, key_size=1024",
            "abort(403)",
        ),
    ),
    Language.JAVASCRIPT: (
        "crypto.js",
        ('"aes-128-ecb"', '"none"', '"HS256"', '1200, 32, "sha256"', "status(403)", *BIND),
    ),
    Language.TYPESCRIPT: (
        "crypto.ts",
        ('"aes-128-ecb"', '"none"', '"HS256"', '1200, 32, "sha256"', "status(403)", *BIND),
    ),
    Language.JAVA: (
        "Crypto.java",
        (
            'Cipher.getInstance("AES/ECB/PKCS5Padding")',
            "1200, 256",
            '"PBKDF2WithHmacSHA1"',
            '("alg", "none")',
            "sendError(403)",
            *BIND,
        ),
    ),
    Language.GO: (
        "crypto.go",
        (
            "des.NewCipher",
            "1200, 32, sha1.New",
            '"none", "HS256"',
            '"0.0.0.0:8443"',
            "WriteHeader(403)",
        ),
    ),
    Language.CSHARP: (
        "Crypto.cs",
        ('"DES"', "CipherMode.ECB", '"none", "HS256"', "1200)", "StatusCode(403)", *BIND),
    ),
    Language.PHP: (
        "crypto.php",
        (
            '"aes-128-ecb"',
            '["none", "HS256"]',
            'hash_pbkdf2("sha1"',
            "1200, 32",
            '"tcp://0.0.0.0:8443"',
            "http_response_code(403)",
        ),
    ),
    Language.KOTLIN: (
        "Crypto.kt",
        (
            'Cipher.getInstance("DES/ECB/PKCS5Padding")',
            "1200, 256",
            '("alg", "none")',
            "return 403",
            *BIND,
        ),
    ),
    Language.RUBY: (
        "crypto.rb",
        ('Cipher.new("aes-128-ecb")', 'algorithm: "none"', '1200, 32, "sha1"', "403", *BIND),
    ),
    Language.C: (
        "crypto.c",
        ('EVP_get_cipherbyname("aes-128-ecb")', '"none"', "1200, EVP_sha1()", "return 403", *BIND),
    ),
    Language.CPP: (
        "crypto.cpp",
        ('EVP_get_cipherbyname("aes-128-ecb")', '"none"', "1200, EVP_sha1()", "return 403", *BIND),
    ),
}
CLIENT = re.compile(r"examplebank|statement|ledger|balance|50000", re.IGNORECASE)


@pytest.mark.parametrize("level", [PrivacyLevel.L2, PrivacyLevel.L3], ids=str)
@pytest.mark.parametrize("language", list(SAMPLES), ids=str)
def test_the_evidence_is_in_the_payload_and_the_client_is_not(
    language: Language, level: PrivacyLevel
) -> None:
    name, evidence = SAMPLES[language]
    source = (FIXTURES / name).read_text("utf-8")
    slice_ = slice_of(segment(name, 1, source.splitlines()), language=language)
    text = ENGINE.process(
        slice_, unredacted(slice_, level), salt=SALT, level=level, scan_id=SCAN_ID
    ).payload.text.expose()
    assert [item for item in evidence if item not in text] == []
    assert CLIENT.search(source)
    assert CLIENT.findall(text) == []
    assert "11111" in text  # the threshold, as the stand-in of its size


def test_every_language_with_a_renamer_has_a_sample() -> None:
    assert set(SAMPLES) == set(default_registry().languages())


# --- the data files ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", [NUMBERS_FILE, STRINGS_FILE, SHORT_STRINGS_FILE])
def test_every_group_names_its_source(name: str) -> None:
    data = tomllib.loads(resources.files(DATA_PACKAGE).joinpath(name).read_text("utf-8"))
    names = [group["name"] for group in data["group"]]
    assert len(set(names)) == len(names)
    assert all(len(group["source"]) > 20 for group in data["group"])
    assert data["version"] >= 1


def test_the_short_words_are_short_and_name_no_business() -> None:
    data = tomllib.loads(
        resources.files(DATA_PACKAGE).joinpath(SHORT_STRINGS_FILE).read_text("utf-8")
    )
    words = [word.casefold() for group in data["group"] for word in group["words"]]
    assert all(1 <= len(word) <= 3 for word in words)
    assert len(set(words)) == len(words)
    telling = {"fee", "emi", "kyc", "aml", "pan", "tan", "gst", "vat", "tax", "nav", "upi", "atm"}
    telling |= {
        "pos",
        "ifs",
        "sip",
        "fd",
        "rd",
        "od",
        "inr",
        "usd",
        "eur",
        "icu",
        "ehr",
        "opd",
        "sku",
    }
    assert telling.isdisjoint(words)


def test_a_round_business_figure_is_in_no_group() -> None:
    for figure in ("50000", "19.75", "250", "5000", "250000", "1111", "11111", "111111"):
        assert places_of(Decimal(figure)) == frozenset(), figure


def test_a_stand_in_is_never_a_listed_value() -> None:
    """``1`` aside, a value written with ones only always means "some value of this size"."""
    listed = set().union(*(group.values for group in number_groups()))
    assert not {Decimal("1" * digits) for digits in range(2, 12)} & listed


@pytest.mark.parametrize(
    "text",
    [
        "AES",
        "AES/ECB",
        "AES/ECB/PKCS5Padding",
        "DESede/CBC/NoPadding",
        "RSA/ECB/PKCS1Padding",
        "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
        "aes-128-ecb",
        "AES-256-GCM",
        "des-ede3-cbc",
        "bf-cbc",
        "rc4",
        "chacha20-poly1305",
        "MD5",
        "sha1",
        "SHA-256",
        "HmacSHA1",
        "none",
        "HS256",
        "verify_signature",
        "TLSv1",
        "TLSv1.2",
        "SSLv3",
        "X-Frame-Options",
        "content-type",
        "SameSite",
        "Lax",
        ANY_HOST,
        "127.0.0.1",
        "::1",
        "0.0.0.0:8080",
        ":8080",
        "localhost:80",
    ],
)
def test_public_vocabulary_is_recognised_as_a_whole_literal(text: str) -> None:
    assert is_security_string(text)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "/",
        ":",
        "AES/ledger",
        "AES/ECB/LedgerPadding",
        "AES/ECB/PKCS5Padding/x",
        "aes-129-ecb",
        "aes-128-ledger",
        "ledger-128-ecb",
        "none of the ledgers",
        "10.0.0.1",
        "10.0.0.1:8080",
        "core.examplebank.in",
        "0.0.0.0:99999",
        "X-ExampleBank-Token",
        "HS256 ledger",
    ],
)
def test_anything_beside_the_vocabulary_is_not(text: str) -> None:
    assert not is_security_string(text)


def test_only_an_address_of_nobody_keeps_the_host_of_a_url() -> None:
    assert is_public_address(ANY_HOST) and is_public_address("LOCALHOST")
    assert not is_public_address("server") and not is_public_address("10.2.0.7")
    renamed = rename_text(
        Language.PYTHON,
        'def f():\n    return "http://127.0.0.1:9000/pay", "http://10.2.0.7:9000/pay"\n',
    )
    assert "http://127.0.0.1:9000/" in renamed.text
    assert "10.2.0.7" not in renamed.text and "/pay" not in renamed.text


# --- a client name spelled like a public word ---------------------------------------------------


def test_a_client_function_called_like_a_digest_is_renamed_beside_the_public_literal() -> None:
    source = (
        "import hashlib\n\ndef blake3(value):\n    return hashlib.new('blake3', value)\n\n"
        "def seal(value):\n    return blake3(value)\n"
    )
    slice_ = slice_of(segment("seal.py", 1, source.splitlines()), language=Language.PYTHON)
    text = ENGINE.process(
        slice_,
        unredacted(slice_, PrivacyLevel.L3),
        salt=SALT,
        level=PrivacyLevel.L3,
        scan_id=SCAN_ID,
    ).payload.text.expose()
    assert "hashlib.new('blake3'" in text
    assert text.count("blake3") == 1


def test_only_whole_quoted_literals_are_hidden_from_a_survival_check() -> None:
    text = json.dumps({"code": 'x(\'sha256\', sha256, "sha256 of it", "HS256")'})
    blanked = blank_security_strings(text)
    assert len(blanked) == len(text)
    assert blanked.count("sha256") == 2 and "HS256" not in blanked


# --- the rule of each site ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "kept"),
    [
        ("abort(403)", True),
        ("return 404", True),
        ("return param, 404", True),
        ("x = 1 if param == 403 else 0", True),
        ("x = 1 if param.status_code >= 500 else 0", True),
        ("status = 403", True),
        ("fee = 403", False),
        ("x = 1 if param > 500 else 0", False),
        ("abort(250)", False),
        ("listen(('0.0.0.0', 443))", True),
        ("pay(443)", False),
        ("x = [8443, param]", True),
        ("balance = 5432", False),
        ("scrypt(param, 7300, 12)", True),
        ("pay(7300)", False),
        ("x = 1 if len(param) > 40 else 0", True),
        ("os.chmod(param, 0o640)", True),
    ],
)
def test_where_a_number_stands_decides_whether_it_is_evidence(code: str, kept: bool) -> None:
    source = f"def f(param):\n    {code}\n"
    text = rename_text(Language.PYTHON, source).text
    numbers = set(re.findall(r"0o\d+|\d{2,}", source)) - {ANY_HOST}
    assert all((number in text) is kept for number in numbers), text


@given(
    st.lists(st.sampled_from(['"', "'", "\\", "\n", "/", " + ", "md5", "acme", "fs", "node:fs"]))
)
def test_blanking_touches_what_stands_right_after_a_quote_and_ends_at_one(parts: list[str]) -> None:
    text = "".join(parts)
    literal = re.compile(r"""(?<=["'`])[^"'`\\\n]{1,64}(?=\\?["'`])""")
    path = re.compile(r"""(?<=["'`])[\w@.-]+(?:/[\w@.~-]+)*(?=\\?["'`])""")
    words = literal.sub(lambda m: " " * len(m[0]) if is_security_string(m[0]) else m[0], text)
    assert blank_security_strings(text) == words
    imports = path.sub(lambda m: " " * len(m[0]) if m[0] in {"fs", "node:fs"} else m[0], text)
    assert blank_public_specifiers(text, {"fs", "node:fs"}) == imports
