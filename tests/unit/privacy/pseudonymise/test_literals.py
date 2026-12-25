"""Unit tests for the literal shapers (E09-03): one case per kind and rule, plus the regressions."""

import re

import pytest

from codekavach.core.models import Location, PrivacyLevel
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.parsing.models import LiteralKind, LiteralSpan
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.literals import (
    ShapeDisplay,
    ShapeProvenance,
    generalise_enum,
    shape,
    shape_content,
)

SALT = ScanSalt(bytes(range(32)))
PLACEHOLDER = "<SECRET:api_key:1>"


class Allow:
    def __init__(self, *words: str) -> None:
        self.words = frozenset(words)

    def is_public(self, word: str) -> bool:
        return word in self.words


def run(content: str, kind: str, allowlist: Allow | None = None) -> tuple[str, ShapeProvenance]:
    return shape_content(
        content,
        kind,
        generator=PseudonymGenerator(SALT),
        allowlist=allowlist or Allow(),
    )


def shaped(content: str, kind: str, allowlist: Allow | None = None) -> str:
    return run(content, kind, allowlist)[0]


def skeleton(text: str) -> str:
    """The shape of a shaped SQL text with every pseudonym number erased."""
    return re.sub(r"(col|tbl)_\d+", "X", text)


# ---- sql ---------------------------------------------------------------------------------------


def test_worked_example_keeps_the_sql_skeleton() -> None:
    text = shaped(
        "SELECT balance, festival_bonus FROM premium_accounts WHERE customer_id = '%s'", "sql"
    )
    assert skeleton(text) == "SELECT X, X FROM X WHERE X = '%s'"
    assert re.fullmatch(r"SELECT col_\d+, col_\d+ FROM tbl_\d+ WHERE col_\d+ = '%s'", text)


def test_sql_worked_example_has_no_domain_word() -> None:
    text = shaped(
        "SELECT balance, festival_bonus FROM premium_accounts WHERE customer_id = '%s'", "sql"
    )
    for word in ("balance", "festival", "bonus", "premium", "accounts", "customer"):
        assert word not in text


@pytest.mark.parametrize("marker", ["?", "%s", "%d", "$1"])
def test_sql_parameter_markers_are_kept(marker: str) -> None:
    # The string is SQL text for a shaper to read, never executed: S608 does not apply.
    assert marker in shaped("SELECT x FROM t WHERE id = " + marker, "sql")  # noqa: S608


def test_sql_named_parameter_keeps_its_colon_and_loses_its_name() -> None:
    text = shaped("SELECT x FROM t WHERE ref = :borrower_ref", "sql")
    assert "borrower_ref" not in text
    assert "= :var_" in text


def test_sql_cast_to_a_client_type_is_a_pseudonym_and_a_builtin_type_stays() -> None:
    text = shaped("SELECT tier::loyalty_tier, amount::numeric FROM t", "sql")
    assert "loyalty_tier" not in text
    assert "::tbl_" in text and "::numeric" in text


def test_a_colon_word_inside_a_quoted_sql_string_is_filled() -> None:
    text = shaped("UPDATE t SET note = 'see :festival_bonus' WHERE id = ?", "sql")
    assert "festival_bonus" not in text and "festival" not in text


def test_sql_names_in_another_script_are_pseudonyms() -> None:
    text = shaped(
        "SELECT * FROM \u090b\u0923 WHERE \u0917\u094d\u0930\u093e\u0939\u0915 = 1", "sql"
    )
    assert not any(ord(char) > 127 for char in text)


def test_sql_keeps_comparison_constant_only_when_security_relevant() -> None:
    kept = shaped("SELECT a FROM t WHERE port_number = 5432", "sql")
    coarsened = shaped("SELECT a FROM t WHERE balance > 250000", "sql")
    assert "5432" in kept
    assert "250000" not in coarsened
    assert "111111" in coarsened


def test_sql_string_content_is_filled_but_format_markers_kept() -> None:
    text = shaped("SELECT a FROM t WHERE status = 'premium member %s'", "sql")
    assert "%s" in text
    assert "premium" not in text


def test_sql_keyword_is_never_replaced() -> None:
    text = shaped("SELECT COUNT(*) FROM orders", "sql")
    assert "COUNT" in text and "SELECT" in text and "FROM" in text


def test_a_word_spelled_like_a_pseudonym_is_still_replaced() -> None:
    """An original identifier that looks like a pseudonym must not reach the provider (I6)."""
    text = shaped("SELECT fn_7777 FROM var_8888", "sql")
    assert "fn_7777" not in text and "var_8888" not in text
    assert "SELECT" in text and "FROM" in text


def test_sql_display_prefixes_are_supplied_by_the_caller() -> None:
    text, _ = shape_content(
        "SELECT balance FROM accounts",
        "sql",
        generator=PseudonymGenerator(SALT),
        allowlist=Allow(),
        display=ShapeDisplay(column_prefix="fld", table_prefix="rel"),
    )
    assert re.fullmatch(r"SELECT fld_\d+ FROM rel_\d+", text)


# ---- url ---------------------------------------------------------------------------------------


def test_url_keeps_scheme_port_and_segment_count_and_loses_host_and_values() -> None:
    text = shaped("https://billing.example.test:8443/v2/customers/x/invoices?token=abc", "url")
    assert text.startswith("https://mod_")
    assert ":8443/" in text
    assert text.count("/") == 6
    assert "billing" not in text and "abc" not in text
    assert text.endswith("?var_1=x") or "=x" in text


def test_url_keeps_allowlisted_query_names() -> None:
    text = shaped("https://a.example.test/x?format=json&token=abc", "url", Allow("format"))
    assert "format=x" in text
    assert "token" not in text and "abc" not in text


@pytest.mark.parametrize(("marker", "form"), [("{id}", "/{var_"), (":id", "/:var_"), ("*", "/*")])
def test_url_template_marker_keeps_its_form(marker: str, form: str) -> None:
    assert form in shaped(f"https://a.example.test/items/{marker}", "url")


@pytest.mark.parametrize("marker", ["{accountId}", ":loanRef"])
def test_url_template_name_is_a_pseudonym(marker: str) -> None:
    text = shaped(f"https://a.example.test/items/{marker}/x", "url")
    assert "accountId" not in text and "loanRef" not in text


def test_url_that_does_not_parse_is_filled_not_kept() -> None:
    text = shaped("mailto:someone@example.test", "url")
    assert "someone" not in text and "example" not in text


# ---- path --------------------------------------------------------------------------------------


def test_path_keeps_separator_style_prefix_count_and_extension() -> None:
    text = shaped("..\\..\\reports\\quarterly.pdf", "path")
    assert text.startswith("..\\..\\")
    assert text.count("\\") == 3
    assert text.endswith(".pdf")
    assert "reports" not in text and "quarterly" not in text


def test_path_keeps_drive_prefix_and_leading_slash() -> None:
    text = shaped("C:/data/customer_exports/q3.csv", "path")
    assert text.startswith("C:/")
    assert text.endswith(".csv")
    assert text.count("/") == 3


def test_path_keeps_a_segment_that_is_on_the_allowlist() -> None:
    text = shaped("/usr/bin/tool", "path", Allow("usr"))
    assert text.startswith("/usr/")


def test_path_with_an_unknown_long_extension_hides_the_extension() -> None:
    text = shaped("reports/loyalty.festival", "path")
    assert "festival" not in text and "loyalty" not in text


@pytest.mark.parametrize("name", ["data/borrowers.csv", "conf/app.json", "web/index.html"])
def test_path_keeps_a_well_known_or_short_extension(name: str) -> None:
    assert shaped(name, "path").endswith(name.rsplit(".", 1)[1])


@pytest.mark.parametrize("ending", [".html", ".png", ".tar.gz", "/.HTML"])
def test_a_bare_file_ending_is_not_the_name_of_a_file(ending: str) -> None:
    """``name + ".html"``: as a name it went into the vault and blocked every other ``.html``."""
    generator = PseudonymGenerator(SALT)
    assert shape_content(ending, "path", generator=generator, allowlist=Allow())[0] == ending
    assert generator.assignments() == ()


@pytest.mark.parametrize("name", [".ledger", ".html.ledger", ".fee", "_list.html"])
def test_a_dotted_name_that_is_no_public_ending_is_replaced(name: str) -> None:
    text = shaped(name, "path")
    assert "ledger" not in text and "fee" not in text and "list" not in text


# ---- HTML --------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["natural", "format", "path"])
@pytest.mark.parametrize("text", ["<b>", "</b>", "<br/>", "</td></tr>", "<H1> ", " <tr>\n<td>"])
def test_a_text_of_bare_html_tags_is_kept(text: str, kind: str) -> None:
    """``"</b>"`` became a file name, and the reviewer no longer saw that a page is built."""
    assert shaped(text, kind) == text


@pytest.mark.parametrize("kind", ["natural", "format", "path"])
@pytest.mark.parametrize(
    "text", ["<ledger>", "<b>ledger</b>", "<b class='ledger'>", "<b><ledger-row>", "<b> ledger"]
)
def test_a_client_word_in_or_between_tags_is_not_kept(text: str, kind: str) -> None:
    assert "ledger" not in shaped(text, kind)


# ---- format ------------------------------------------------------------------------------------


def test_format_keeps_specifiers_exactly_and_in_order() -> None:
    text = shaped("Hi %s, you owe %5.2f and %-8d more", "format")
    assert re.findall(r"%[-+ #0-9.]*[a-zA-Z]", text) == ["%s", "%5.2f", "%-8d"]


def test_format_replaces_internal_placeholder_name_and_keeps_format_spec() -> None:
    text = shaped("Dear {customer_name}, balance {0:>10.2f}", "format")
    assert "{customer_name}" not in text
    assert "{0:>10.2f}" in text


def test_format_keeps_public_named_placeholder() -> None:
    text = shaped("hello %(date)s", "format", Allow("date"))
    assert "%(date)s" in text


def test_format_keeps_escaped_braces() -> None:
    assert "{{" in shaped("literal {{braces}} here", "format")


def test_format_spec_that_is_not_a_directive_is_filled() -> None:
    text = shaped('{amount:{"tier": "festival"}} for {name:customerSegment}', "format")
    for word in ("festival", "tier", "customerSegment", "amount"):
        assert word not in text


@pytest.mark.parametrize(
    "field", ["{total!r:>10}", "{0:.2f}", "{:?}", "{0,10:N2}", "{1:C}", "{:08x}", "{:,}"]
)
def test_format_directive_after_the_colon_is_kept(field: str) -> None:
    spec = field[field.index(":") :] if ":" in field else field
    assert spec in shaped("Total " + field, "format")


def test_format_width_named_by_an_argument_is_a_pseudonym() -> None:
    text = shaped("{value:>columnWidth$}", "format")
    assert "columnWidth" not in text and "$}" in text


# ---- regex -------------------------------------------------------------------------------------


def test_regex_keeps_metacharacters_quantifiers_and_classes() -> None:
    text = shaped(r"^[0-9]{3}-(\d+)$", "regex")
    assert text == r"^[0-9]{3}-(\d+)$"


def test_regex_replaces_long_alphabetic_runs_outside_classes() -> None:
    text = shaped(r"customer\d+", "regex")
    assert "customer" not in text
    re.compile(text)  # raises when the shaped pattern is invalid


def test_regex_named_group_is_shaped_and_still_compiles() -> None:
    text = shaped(r"(?P<account_id>\d+)", "regex")
    assert "account_id" not in text
    re.compile(text)  # raises when the shaped pattern is invalid


def test_regex_that_breaks_when_shaped_falls_back_to_a_filler() -> None:
    # Two distinct group names that become the same filler once shaped: a duplicate group name.
    content, provenance = run(r"(?P<abcd>x)(?P<efgh>y)", "regex")
    re.compile(content)  # raises when the shaped pattern is invalid
    assert "abcd" not in content and "efgh" not in content
    assert provenance.fallbacks == 1


def test_regex_that_does_not_compile_is_replaced_not_sent() -> None:
    content, provenance = run(r"[unclosed", "regex")
    assert content == "x" * len(r"[unclosed")
    assert provenance.fallbacks == 1


def test_regex_character_class_loses_its_words() -> None:
    text = shaped(r"^[KavachBank]+[A-Za-z0-9_\-]{3}$", "regex")
    assert "KavachBank" not in text
    assert "[A-Za-z0-9_\\-]" in text
    re.compile(text)  # the shaped pattern still compiles


# ---- natural -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "ok",
        "rb",
        "GET",
        "id",
        "sh",
        "-c",
        ".py",
        "or",
        "AND",
        "md5",
        "DES",
        "gi",
        "12",
        "0",
        "m",
        "a,b",
        "",
        " - ",
        "₹",
        "x=1",
    ],
)
def test_a_public_short_string_is_kept_verbatim(text: str) -> None:
    assert shaped(text, "natural") == text


@pytest.mark.parametrize("text", ["fee", "KYC", "EMI", "SB", "NAV", "pan", "abc", "T1x"])
def test_a_short_word_of_the_client_becomes_a_token(text: str) -> None:
    """``"fee"`` alone was enough for a keyword classifier to name the sector of the sample."""
    assert re.fullmatch(r"const_\d+", shaped(text, "natural"))


@pytest.mark.parametrize(
    ("text", "expected"), [("Rs.", "xx."), ("\u0915\u0930", "xx"), (" OD", " xx")]
)
def test_a_short_piece_of_text_keeps_its_shape_and_loses_its_word(text: str, expected: str) -> None:
    assert shaped(text, "natural") == expected


def test_equal_short_strings_stay_equal_and_different_ones_differ() -> None:
    generator = PseudonymGenerator(SALT)
    first, again, other = (
        shape_content(text, "natural", generator=generator, allowlist=Allow())[0]
        for text in ("fee", "fee", "tax")
    )
    assert first == again != other


def test_natural_long_string_becomes_a_same_length_filler() -> None:
    text = shaped("Payment failed", "natural")
    assert text == "xxxxxxx xxxxxx"


def test_natural_keeps_allowlisted_words() -> None:
    assert shaped("Use the Requests library", "natural", Allow("Requests")) == (
        "xxx xxx Requests xxxxxxx"
    )


# ---- placeholders ------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["sql", "url", "path", "format", "regex", "natural"])
def test_placeholder_passes_through_every_shaper_byte_for_byte(kind: str) -> None:
    content = {
        "sql": "SELECT a FROM t WHERE k = '" + PLACEHOLDER + "'",  # noqa: S608
        "url": f"https://h.example.test/{PLACEHOLDER}/x",
        "path": f"/srv/{PLACEHOLDER}/file.txt",
        "format": f"Use {PLACEHOLDER} for %s",
        "regex": f"{PLACEHOLDER}[0-9]+",
        "natural": f"The {PLACEHOLDER} value",
    }[kind]
    assert PLACEHOLDER in shaped(content, kind)


# ---- levels, kinds and provenance --------------------------------------------------------------


def test_unknown_kind_is_refused() -> None:
    with pytest.raises(PseudonymError):
        run("anything", "not_a_kind")


def _span(text: str, kind: LiteralKind) -> LiteralSpan:
    location = Location(path="a.py", start_line=1, end_line=1, start_col=1, end_col=len(text) + 1)
    return LiteralSpan(location=location, kind=kind, raw_text=text)


def test_shape_refuses_level_l0_because_nothing_is_sent() -> None:
    with pytest.raises(PseudonymError):
        shape(
            _span("hello world", "natural"),
            generator=PseudonymGenerator(SALT),
            allowlist=Allow(),
            level=PrivacyLevel.L0,
        )


def test_shape_dispatches_on_span_kind() -> None:
    text = shape(
        _span("Payment failed", "natural"),
        generator=PseudonymGenerator(SALT),
        allowlist=Allow(),
        level=PrivacyLevel.L2,
    )
    assert text == "xxxxxxx xxxxxx"


def test_provenance_counts_kept_and_replaced_tokens() -> None:
    _, provenance = run("SELECT balance FROM accounts", "sql")
    assert provenance.tokens_replaced == 2
    assert provenance.tokens_kept == 2


# ---- enumeration-like values (E26-02) ------------------------------------------------------------


def test_one_enum_value_gives_one_token_and_another_value_another() -> None:
    generator = PseudonymGenerator(SALT)

    def shape_one(content: str) -> str:
        return shape_content(content, "natural", generator=generator, allowlist=Allow())[0]

    first, again, other = shape_one("SUPER_ADMIN"), shape_one("SUPER_ADMIN"), shape_one("AUDITOR")
    assert re.fullmatch(r"const_\d+", first)
    assert first == again != other
    assert generalise_enum("SUPER_ADMIN", generator=generator) == first


@pytest.mark.parametrize("value", ["pending-review", "Premium", "tier2", "fn_1"])
def test_one_word_values_become_tokens(value: str) -> None:
    text, provenance = run(value, "natural")
    assert re.fullmatch(r"const_\d+", text)
    assert provenance.tokens_replaced == 1


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("premium account holder", "xxxxxxx xxxxxxx xxxxxx"),  # prose keeps its filler shape
        ("ledger.db", "xxxxxx.xx"),  # a dotted name keeps its shape, as a path would
        ("content-type", "content-type"),  # every part public: kept
    ],
)
def test_other_natural_literals_keep_their_previous_shaping(value: str, expected: str) -> None:
    assert shaped(value, "natural", Allow("content", "type")) == expected


@pytest.mark.parametrize(
    "pattern",
    [
        r"[^]Secretword]+",
        r"[]Secretword]",
        r"[\]Secretword]",
        r"\p{L}Secretword",
        r"\N{DIGIT ONE}Secretword",
    ],
)
def test_regex_classes_and_escapes_are_shaped_and_still_compile(pattern: str) -> None:
    content, _ = run(pattern, "regex")
    assert "Secretword" not in content
    re.compile(content)


def test_regex_with_an_unclosed_unicode_escape_is_replaced_not_sent() -> None:
    content, provenance = run(r"\p{Secretword", "regex")
    assert "Secretword" not in content
    assert provenance.fallbacks == 1


def test_sql_quoted_identifiers_comments_and_casts_are_shaped() -> None:
    sql = (
        'SELECT "LedgerAccount", `PremiumRate` FROM payouts -- internal settlement note\n'
        "WHERE id = :customerId AND created::timestamp > now() AND amount > ?"
    )
    text = shaped(sql, "sql")
    for word in ("LedgerAccount", "PremiumRate", "settlement", "customerId"):
        assert word not in text
    assert "::timestamp" in text and "?" in text and text.count("\n") == 1
