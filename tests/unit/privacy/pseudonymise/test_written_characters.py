r"""Client text written as escape sequences, link schemes, tag keys and guards stays inside (I6).

``"\u092e\u0930"`` is a word of the client's as much as the letters themselves, and a grammar
that gives an escape sequence a node of its own put it outside every string. The other half: an
escape that is syntax (a tab, a NUL byte, a direction mark) is evidence and stays, and a string
that holds one is still read as what it is.
"""

import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.models import Language, PrivacyLevel
from codekavach.parsing import parse
from codekavach.parsing.escapes import without_escapes
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.pseudonymise.escapes import hide_escape
from codekavach.privacy.pseudonymise.evidence import is_public_scheme
from codekavach.privacy.pseudonymise.renamers.registry import default_registry
from tests.support.factories import SCAN_ID
from tests.support.payload import SALT, segment, slice_of, unredacted

# One statement per language around the string literal ``{s}``.
HOLDERS = {
    Language.PYTHON: "a = {s}",
    Language.JAVASCRIPT: "const a = {s};",
    Language.TYPESCRIPT: "const a: string = {s};",
    Language.JAVA: "class A {{ String a = {s}; }}",
    Language.GO: "var a = {s}",
    Language.CSHARP: "class A {{ string a = {s}; }}",
    Language.PHP: "$a = {s};",
    Language.KOTLIN: "val a = {s}",
    Language.RUBY: "a = {s}",
    Language.C: "char *a = {s};",
    Language.CPP: "auto a = {s};",
}
LANGUAGES = sorted(HOLDERS)


def payload(language: Language, source: str, level: PrivacyLevel = PrivacyLevel.L3) -> str:
    slice_ = slice_of(segment("a", 5, source.split("\n")), language=language)
    result = Pseudonymiser().process(
        slice_, unredacted(slice_, level), salt=SALT, level=level, scan_id=SCAN_ID
    )
    return result.payload.text.expose()


def held(language: Language, literal: str) -> str:
    text = payload(language, HOLDERS[language].format(s=literal))
    assert parse("a", language, text).error_count == 0
    return text


def test_every_language_has_a_holder() -> None:
    assert set(HOLDERS) == set(default_registry().languages())


@pytest.mark.parametrize("level", [PrivacyLevel.L2, PrivacyLevel.L3], ids=str)
@pytest.mark.parametrize("language", LANGUAGES, ids=str)
def test_a_word_written_as_code_points_does_not_leave(
    language: Language, level: PrivacyLevel
) -> None:
    form = "\\u{%04x}" if language is Language.PHP else "\\u%04x"
    word = "".join(form % ord(letter) for letter in "मरीगोल्ड")
    source = HOLDERS[language].format(s=f'"{word}"')
    text = payload(language, source, level)
    assert not re.search(r"\\u\{?09", text)
    assert text.count("0078") == 8


@pytest.mark.parametrize("language", [x for x in LANGUAGES if x is not Language.KOTLIN], ids=str)
def test_a_word_or_key_written_as_bytes_does_not_leave(language: Language) -> None:
    if language is Language.JAVA:
        octal = held(language, r'"\155\141\162\151"')
        assert r"\170\170\170\170" in octal
        return
    text = held(language, r'"\x6d\x61\x72\x69\x13\x8f\xf2"')
    assert r"\x78" * 7 in text


@pytest.mark.parametrize("language", LANGUAGES, ids=str)
def test_escapes_that_are_syntax_stay_and_the_words_between_them_are_shaped(
    language: Language,
) -> None:
    text = held(language, r'"SELECT saffron\nFROM payees\nWHERE seat = 1"')
    assert re.search(r"SELECT \w+_\d+\\nFROM tbl_\d+\\nWHERE col_\d+ = 1", text)
    text = held(language, r'"saffron desk\tmarigold desk\n"')
    assert re.search(r'"xxxxxxx xxxx\\txxxxxxxx xxxx\\n"', text)


@pytest.mark.parametrize(
    "escape",
    [r"\n", r"\t", r"\\", r"\"", r"\x00", r"\0", r"\033", r"\x1b", r"\x2f", r"\u202e", r"\u200b",
     r"\u0000", r"\u{1F600}", r"\N{EN DASH}"],
)  # fmt: skip
def test_an_escape_that_is_no_text_is_shown(escape: str) -> None:
    assert hide_escape(escape) == escape


@given(st.integers(min_value=0, max_value=0x10FFFF))
def test_an_escaped_letter_or_digit_is_never_shown(code: int) -> None:
    forms = [f"\\u{{{code:x}}}", f"\\U{code:08x}"]
    if code <= 0xFFFF:
        forms.append(f"\\u{code:04x}")
    if chr(code).isalnum():
        for form in forms:
            shown = hide_escape(form)
            assert shown != form or code == 0x78
            assert len(shown) == len(form)


def test_the_text_of_a_literal_is_read_without_its_escapes() -> None:
    assert without_escapes(r"a\tword\x41\\") == "a wordx\\"
    kinds = {
        text: parse("a.py", Language.PYTHON, f'a = "{text}"').string_literals()[0].kind
        for text in (r"one\ttwo", r"C:\\temp\\one", r"SELECT a\nFROM b\nWHERE c = 1")
    }
    assert list(kinds.values()) == ["natural", "path", "sql"]


@pytest.mark.parametrize("language", [Language.C, Language.CPP], ids=str)
def test_a_word_of_several_characters_in_single_quotes_is_blanked(language: Language) -> None:
    text = payload(language, "int a = 'mari';\nchar b = 'm';\nchar c = '\\n';")
    assert "'xxxx'" in text and "'m'" in text and "'\\n'" in text


@pytest.mark.parametrize("language", LANGUAGES, ids=str)
def test_a_link_scheme_of_the_client_takes_a_token(language: Language) -> None:
    text = held(language, '"marigoldpay://pay/now"')
    assert "marigold" not in text
    assert re.search(r'"mod_\d+://mod_\d+/', text)
    assert '"https://mod_' in held(language, '"https://api.marigold.in/now"')


def test_only_published_schemes_are_public() -> None:
    public = ["https", "HTTP", "file", "jar", "git+ssh", "postgresql+psycopg2", "mongodb+srv"]
    assert all(is_public_scheme(name) for name in public)
    assert not any(is_public_scheme(name) for name in ["marigold", "https+marigold", "", "app"])


def test_a_struct_tag_key_of_the_client_is_blanked() -> None:
    source = (
        'type A struct {\n\tSeat int `json:"seat,omitempty" marigold:"seat" validate:"min=3"`\n}'
    )
    text = payload(Language.GO, source)
    assert "marigold" not in text
    assert re.search(r'`json:"\w+,omitempty" xxxxxxxx:"\w+" validate:"min=3"`', text)


@pytest.mark.parametrize("language", [Language.C, Language.CPP], ids=str)
def test_a_header_guard_of_the_client_is_renamed_and_a_predefined_macro_is_not(
    language: Language,
) -> None:
    text = payload(
        language, "#ifndef __MARIGOLD_DESK_H__\n#ifdef __GNUC__\nint a = __LINE__;\n#endif\n#endif"
    )
    assert "MARIGOLD" not in text
    assert "__GNUC__" in text and "__LINE__" in text


@pytest.mark.parametrize(
    ("pattern", "shown"),
    [
        (r"^MG-73125-\d{4,10}$", r"^MG-11111-\d{4,10}$"),
        (r"^\u006d\u0061rigold[A-Z0-9]{2}\s$", r"^\u0078\u0078xxxxxx[A-Z0-9]{2}\s$"),
        (r"^(\d)\1[^\x00-\x1f]*$", r"^(\d)\1[^\x00-\x1f]*$"),
    ],
)
def test_a_pattern_keeps_its_structure_and_not_its_client_text(pattern: str, shown: str) -> None:
    assert f"/{shown}/" in payload(Language.JAVASCRIPT, f"const a = /{pattern}/;")
    assert f'r"{shown}"' in payload(Language.PYTHON, f'import re\na = re.compile(r"{pattern}")')


@given(st.text(alphabet=r"""\xuUN{}0179afnr "/%:.""", max_size=24))
def test_any_run_of_escapes_is_shaped_or_refused(text: str) -> None:
    """No text of escapes makes the engine fail in any way but closed."""
    source = f'a = "{text}"'
    if parse("a.py", Language.PYTHON, source).error_count:
        return
    try:
        shaped = payload(Language.PYTHON, source)
    except PseudonymError:
        return
    assert parse("a", Language.PYTHON, shaped).error_count == 0


# ---- patterns, single backslashes and library names --------------------------------------------

PATTERN_CALLS = {
    Language.PYTHON: 'import re\nre.fullmatch(r"{p}", v)',
    Language.JAVASCRIPT: 'const ok = new RegExp("{p}").test(v);',
    Language.JAVA: 'class A {{ boolean f(String v) {{ return v.matches("{p}"); }} }}',
    Language.GO: "var ok = regexp.MustCompile(`{p}`)",
    Language.CSHARP: 'class A {{ object a = new Regex("{p}"); }}',
    Language.PHP: "$ok = preg_match('{p}', $v);",
    Language.KOTLIN: 'val ok = "{p}".toRegex()',
    Language.RUBY: 'ok = Regexp.new("{p}")',
}


@pytest.mark.parametrize("language", sorted(PATTERN_CALLS))
def test_a_validation_pattern_with_a_slash_stays_readable(language: Language) -> None:
    """Shaped as a path it read ``file_2/file_3``, and the model could not judge the check."""
    text = payload(language, PATTERN_CALLS[language].format(p="^[a-z]{3,20}/marigold[0-9]{2}$"))
    assert "^[a-z]{3,20}/xxxxxxxx[0-9]{2}$" in text


def test_a_ruby_pattern_literal_keeps_its_anchors_and_loses_its_words() -> None:
    text = payload(Language.RUBY, r"ok = v =~ /\A[a-z]{2,9}-marigold\z/")
    assert r"/\A[a-z]{2,9}-xxxxxxxx\z/" in text


def test_a_pattern_cut_by_an_escape_keeps_its_punctuation() -> None:
    source = r'class A { boolean f(String v) { return v.matches("^[^\\w./]+marigold(\\d{3})$"); } }'
    assert r'"^[^\\x./]+xxxxxxxx(\\x{3})$"' in payload(Language.JAVA, source)


@pytest.mark.parametrize(
    ("language", "source"),
    [
        (Language.PYTHON, r'a = "C:\Marigold\Users"'),
        (Language.PHP, r'$a = "C:\Marigold\Users";'),
        (Language.PHP, "$a = <<<EOT\nC:\\Marigold\\Users\nEOT;"),
        (Language.PHP, r'preg_match("/^marigold-(\d+)\/x$/D", $v);'),
    ],
)
def test_a_single_backslash_in_a_string_does_not_fail_the_candidate(
    language: Language, source: str
) -> None:
    text = payload(language, source).lower()
    assert "arigold" not in text and "users" not in text


@pytest.mark.parametrize(
    ("language", "source", "kept"),
    [
        (Language.PHP, "define('MARIGOLD_KEY', $v);", "define("),
        (Language.KOTLIN, 'val a = Regex("[a-z]")', "Regex("),
        (Language.C, "void f(int marigold) { char *p = alloca(marigold); }", "alloca("),
        (Language.RUBY, "skip_before_action :verify_authenticity_token", ":verify_authenticity"),
        (Language.RUBY, "a = Digest::MD5.hexdigest(marigold)", "Digest::MD5.hexdigest("),
        (
            Language.GO,
            'import "crypto/tls"\nvar marigold = tls.Config{MinVersion: tls.VersionTLS10}',
            "{MinVersion: tls.VersionTLS10}",
        ),
    ],
)
def test_a_library_name_that_nothing_binds_stays(
    language: Language, source: str, kept: str
) -> None:
    text = payload(language, source)
    assert kept in text and "marigold" not in text.lower()


def test_a_client_function_with_a_listed_name_is_still_renamed() -> None:
    text = payload(Language.PHP, "function define($a) { return $a; }\n$b = define($c);")
    assert "define" not in text
