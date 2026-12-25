"""The six egress leak scanners (E12-02): one test group per block code, then the shared rules."""

import json
import logging
from collections.abc import Iterator
from typing import Any

import pytest
from hypothesis import assume, given
from hypothesis import settings as settings_
from hypothesis import strategies as st

from codekavach.config import Settings
from codekavach.config.merge import deep_merge
from codekavach.core.models import PrivacyLevel
from codekavach.privacy.egress import scanners
from codekavach.privacy.egress.guard import BoundScanner, LeakScanner, ScannerRegistry
from codekavach.privacy.egress.models import EgressMeta
from codekavach.privacy.egress.scanners import _TOOL_WORDS as TOOL_WORDS
from codekavach.privacy.egress.scanners import (
    SCANNER_IDS,
    AggregationScanner,
    BudgetScanner,
    DomainTermScanner,
    ExactLabelScanner,
    OriginalMatcher,
    ResidualPiiScanner,
    ResidualSecretScanner,
    VaultOriginalScanner,
    default_scanners,
    register_default_scanners,
    release,
    warm,
)
from codekavach.privacy.egress.textview import json_strings, mark_invisible, normalise, view_of
from codekavach.privacy.slicing.metrics import ScanDisclosure
from tests.support.slicing import make_index
from tests.unit.privacy.detect.secrets.test_fragments import lines_of
from tests.unit.privacy.slicing.test_metrics import make, seg

META = EgressMeta(provider="hosted", model="m", level=PrivacyLevel.L3, payload_hash="0" * 64)
ORIGINAL = "calculate_festival_bonus"
OTHER = "AccountLedgerEntry"


class FakeVault:
    """The part of a vault a scanner may use: originals, and a count to detect change."""

    def __init__(self, originals: list[str]) -> None:
        self.originals = originals

    def iter_originals(self, *, min_len: int = 4) -> Iterator[str]:
        yield from (item for item in self.originals if len(item) >= min_len)

    def original_count(self, min_len: int = 4) -> int:
        return len(list(self.iter_originals(min_len=min_len)))


def settings(**privacy: Any) -> Settings:
    return Settings.model_validate(deep_merge({}, {"privacy": privacy}))


def body_of(text: str) -> bytes:
    return json.dumps({"payload": text}).encode("utf-8")


def bound(scanner: Any, vault: FakeVault | None = None, config: Settings | None = None) -> Any:
    if isinstance(scanner, BoundScanner):
        scanner.bind(vault, config or settings())
    return scanner


def vault_scanner(*originals: str, config: Settings | None = None) -> VaultOriginalScanner:
    scanner = VaultOriginalScanner()
    scanner.bind(FakeVault(list(originals)), config or settings())
    return scanner


@pytest.fixture(autouse=True)
def _forget_body() -> Iterator[None]:
    yield
    release(ScannerRegistry())


# --- the text view -----------------------------------------------------------------------------


def test_normalise_folds_case_whitespace_zero_width_and_lookalikes() -> None:
    assert normalise("Fo\u200bo\u202e   BAR\n\tbaz") == "foo bar baz"
    assert normalise("\u0430ccount") == "account"  # Cyrillic a
    assert normalise("\uff46\uff55\uff4c\uff4c") == "full"  # full-width forms


def test_a_json_body_is_read_through_its_escapes() -> None:
    raw = '{"k\\u0065y": "va\\u006cue", "n": [1, "x"]}'
    assert json_strings(raw) == "key\nvalue\nn\nx"
    assert json_strings("not json {") is None


def test_a_repeated_key_keeps_every_value() -> None:
    raw = '{"null": "first", "null": ["second", {"null": "third", "null": "fourth"}]}'
    assert json_strings(raw) == "null\nfirst\nnull\nsecond\nnull\nthird\nnull\nfourth"


def test_the_view_of_a_body_is_decoded_once_per_body() -> None:
    body = body_of("abc")
    assert view_of(body) is view_of(body)
    assert view_of(body_of("abc")) is not view_of(body)


def test_an_escaped_line_break_does_not_join_the_word_after_it() -> None:
    """``conn`` is no part of the public name ``connect``, also at the start of a line."""
    code = 'x = 1\nconnect()\n\tconnect()\nprint("\\nconnect")'
    raw = view_of(body_of(code)).normal_raw
    assert "nconnect" not in raw.replace("\\\\nconnect", "") and "tconnect" not in raw
    assert vault_scanner("conn").scan(body_of("x = 1\nconnect()\n\tconnect()"), META) == ()
    assert view_of(b"\\nconnect").normal_raw == "\\nconnect"  # not JSON: read as it is


def test_an_invalid_utf8_body_is_decoded_with_replacement_and_still_scanned() -> None:
    scanner = vault_scanner(ORIGINAL)
    hits = scanner.scan(b"\xff\xfe " + ORIGINAL.encode(), META)
    assert [h.block_code for h in hits] == ["vault_identifier"]


# --- vault_identifier --------------------------------------------------------------------------

ESCAPED = json.dumps({"p": ORIGINAL}, ensure_ascii=True).encode().replace(b"calc", b"\\u0063alc")
FORMS = {
    "plain": body_of(f"x = {ORIGINAL}(1)"),
    "json_escaped": ESCAPED,
    "case_changed": body_of(f"x = {ORIGINAL.upper()}(1)"),
    "zero_width": body_of(f"x = {ORIGINAL[:5]}\u200b{ORIGINAL[5:]}(1)"),
    "bidi_mark": body_of(f"x = {ORIGINAL[:9]}\u202e{ORIGINAL[9:]}(1)"),
    "cyrillic_lookalike": body_of(f"x = {ORIGINAL.replace('a', chr(0x430))}(1)"),
    "inside_a_longer_word": body_of(f"x = pre_{ORIGINAL}_post(1)"),
    "inside_a_sentence": body_of(f"Please review the function {ORIGINAL} below."),
}


@pytest.mark.parametrize("form", sorted(FORMS))
def test_an_original_in_any_listed_form_is_found(form: str) -> None:
    hits = vault_scanner(ORIGINAL, OTHER).scan(FORMS[form], META)
    assert len(hits) == 1
    assert (hits[0].scanner_id, hits[0].block_code) == ("vault_original", "vault_identifier")
    assert hits[0].count == 1
    assert hits[0].first_offset >= 0


def test_a_clean_body_has_no_hit() -> None:
    assert vault_scanner(ORIGINAL, OTHER).scan(body_of("var_1 = fn_2(var_3)"), META) == ()


def test_count_and_first_offset_cover_every_occurrence() -> None:
    hits = vault_scanner(ORIGINAL).scan(body_of(f"{ORIGINAL} a {ORIGINAL} b {ORIGINAL}"), META)
    assert hits[0].count == 3
    assert hits[0].first_offset >= 0  # an offset into the view that matched, not the body


def test_originals_shorter_than_four_characters_are_not_checked() -> None:
    assert vault_scanner("abc", "id").scan(body_of("abc id abc"), META) == ()


def test_a_name_on_the_public_allowlist_is_not_an_original() -> None:
    scanner = vault_scanner("print", "isinstance", "append", ORIGINAL)
    assert scanner.scan(body_of("print(isinstance(x, list)); y.append(1)"), META) == ()
    assert len(scanner.scan(body_of(ORIGINAL), META)) == 1


def test_a_pseudonym_token_that_collides_with_an_original_is_not_checked() -> None:
    scanner = vault_scanner("var_12", "fn_3", "cls_4", "SECRET", "aws_access_key")
    assert scanner.scan(body_of("var_12 = fn_3(cls_4) <SECRET:aws_access_key:1>"), META) == ()


def test_exclusions_apply_only_to_the_exact_names() -> None:
    scanner = vault_scanner("printer_queue")  # contains the public word print
    assert len(scanner.scan(body_of("printer_queue.flush()"), META)) == 1


def test_a_public_import_path_is_not_searched_for_a_client_name_and_the_word_elsewhere_is() -> None:
    scanner = vault_scanner("labstack", "github")
    assert not scanner.scan(body_of('import "github.com/labstack/echo"'), META)
    assert not scanner.scan(body_of('import "github.com/file_1/file_2"'), META)
    assert scanner.scan(body_of('import "github.com/labstack/echo"\nlabstack.Open()'), META)
    assert scanner.scan(body_of('import "github.com/file_1/labstack"'), META)


def test_a_public_word_of_a_configuration_file_is_not_the_clients_name_in_such_a_file_only() -> (
    None
):
    """The key ``replicas`` of a manifest does not disclose that a variable has that name too."""
    scanner = vault_scanner("replicas", "limitRange", ORIGINAL)
    manifest = META.evolve(structured=True)
    assert scanner.scan(body_of("replicas: 3"), manifest) == ()
    assert scanner.scan(body_of("replicas: 3"), META)[0].count == 1
    for leak in ("my_replicas: 3", "limitRange: 3", f"name: {ORIGINAL}", "replicas-zone: 3"):
        assert scanner.scan(body_of(leak), manifest)[0].block_code == "vault_identifier", leak


def test_the_automaton_is_rebuilt_when_the_vault_grows() -> None:
    vault = FakeVault([OTHER])
    scanner = VaultOriginalScanner()
    scanner.bind(vault, settings())
    assert scanner.scan(body_of(ORIGINAL), META) == ()
    vault.originals.append(ORIGINAL)  # a context round added a mapping
    scanner.bind(vault, settings())
    assert len(scanner.scan(body_of(ORIGINAL), META)) == 1


def test_warm_builds_before_the_first_request_and_release_drops_it() -> None:
    registry = register_default_scanners(ScannerRegistry(), ScanDisclosure(repo_lines=100))
    warm(registry, FakeVault([ORIGINAL]), settings())
    scanner = next(item for item in registry if isinstance(item, VaultOriginalScanner))
    assert len(scanner.scan(body_of(ORIGINAL), META)) == 1
    release(registry)
    with pytest.raises(RuntimeError, match="not been built"):
        scanner.scan(body_of(ORIGINAL), META)


def test_binding_without_a_vault_fails() -> None:
    with pytest.raises(RuntimeError, match="needs the vault"):
        VaultOriginalScanner().bind(None, settings())


@settings_(max_examples=80, deadline=None)
@given(data=st.data())
def test_an_original_inside_a_word_the_tool_writes_is_not_a_hit_but_the_word_itself_is(
    data: st.DataObject,
) -> None:
    """``resolved`` (a client variable) inside the stub label ``unresolved`` is the tool's text.

    Before the tool's own words were known, every L3 slice with an unresolved-callee stub was
    blocked once any scan of the project had renamed a variable called ``resolved``.
    """
    word = data.draw(st.sampled_from(sorted(w for w in TOOL_WORDS if len(w) >= 5)))
    start = data.draw(st.integers(0, len(word) - 4))
    end = data.draw(st.integers(start + 4, len(word)))
    part = word[start:end]
    scanner = vault_scanner(part)
    # a public or placeholder word (``return``, ``value``) is never a pattern; nothing to test
    assume(len(scanner.scan(body_of(f"{part} = 1"), META)) == 1)
    assume(len(vault_scanner(word).scan(body_of(f"{word} = 1"), META)) == 1)
    tool_line = body_of(f"# {word}\ndef fn_4(*args): ...\n# effects_unknown; derived_syntactic")
    if part != word:
        assert scanner.scan(tool_line, META) == ()
    else:
        assert len(scanner.scan(tool_line, META)) == 1
    # the same original inside a client's own word, or in clear, is still a hit
    assert len(scanner.scan(body_of(f"x = my_{word}_2"), META)) == 1
    assert len(vault_scanner(word).scan(tool_line, META)) == 1  # a client name equal to it


def test_the_stub_label_unresolved_does_not_match_the_original_resolved() -> None:
    assert "unresolved_callee" in TOOL_WORDS
    body = body_of("# unresolved_callee\ndef fn_4(*args, **param_8): ...\n")
    assert vault_scanner("resolved").scan(body, META) == ()
    assert len(vault_scanner("resolved").scan(body_of("if (!resolved.ok) {}"), META)) == 1


def test_a_placeholder_subtype_does_not_match_an_original_inside_it() -> None:
    """A client name such as ``conn`` inside ``<SECRET:connection_string:1>`` blocked every slice
    of a file with a redacted connection string."""
    body = body_of('const_8 = "<SECRET:connection_string:1>"\n')
    assert vault_scanner("onnection").scan(body, META) == ()
    assert len(vault_scanner("onnection").scan(body_of("x = onnection_pool"), META)) == 1


@pytest.mark.parametrize("level", [PrivacyLevel.L2, PrivacyLevel.L3, PrivacyLevel.L4])
def test_a_pseudonymising_level_is_compared_with_the_vault(level: PrivacyLevel) -> None:
    meta = META.model_copy(update={"level": level})
    assert len(vault_scanner(ORIGINAL).scan(body_of(f"{ORIGINAL}()"), meta)) == 1


def test_an_l1_payload_keeps_names_by_definition_and_is_not_compared_with_the_vault() -> None:
    """ADR-0010: L1 renames nothing, so the vault (names other scans renamed) does not apply.

    Without this, the first L1 scan of a project passed and every L1 scan after an L2 or L3 scan
    of the same project was blocked: the outcome depended on history, not on the payload.
    """
    meta = META.model_copy(update={"level": PrivacyLevel.L1})
    assert vault_scanner(ORIGINAL).scan(body_of(f"{ORIGINAL}()"), meta) == ()


def test_an_l1_payload_is_still_checked_for_secrets_and_domain_terms() -> None:
    meta = META.model_copy(update={"level": PrivacyLevel.L1})
    secret = bound(ResidualSecretScanner()).scan(body_of(f'key = "{AWS_EXAMPLE}"'), meta)
    assert [hit.block_code for hit in secret] == ["residual_secret"]
    terms = bound(DomainTermScanner(), config=settings(domain_terms=["Phoenix Ledger"]))
    assert len(terms.scan(body_of("the Phoenix Ledger"), meta)) == 1


@pytest.mark.parametrize(
    "code",
    [
        "import os, sqlite3\nsqlite3.connect(path)",
        "from sqlite3 import connect",
        "const db = require('sqlite3'); sqlite3.open()",
        "import java.sql.Connection;\njava.sql.Statement s;",
        "using System.Data;\nSystem.Data.DataRow row;",
        "use Illuminate\\Http\\Request;",
        'import (\n\t"net/http"\n)\nhttp.Get(u)',
    ],
)
def test_the_name_of_a_package_that_the_text_imports_is_not_the_clients(code: str) -> None:
    originals = ("sqlite3", "java", "java.sql", "system", "data", "Illuminate", "http", "net/http")
    scanner = vault_scanner(*originals, "sqlite3_ledger", "java.overdraft")
    assert scanner.scan(body_of(code), META) == ()
    for leak in ("sqlite3_ledger()", "java.overdraft", "x = 'sqlite3_ledger'"):
        assert len(scanner.scan(body_of(code + "\n" + leak), META)) == 1, leak


@pytest.mark.parametrize(
    "code",
    ["sqlite3()", "x = 'a sqlite3'", "import overdraft.sqlite3", "import java.sql.overdraft"],
)
def test_the_name_of_a_package_that_the_text_does_not_import_is_a_hit(code: str) -> None:
    assert len(vault_scanner("sqlite3", "overdraft").scan(body_of(code), META)) == 1


@pytest.mark.parametrize(
    "code",
    [
        "from django.contrib.auth.decorators import login_required\n@login_required",
        "from django.mod_1.mod_2 import login_required as fn_1, TimestampSigner\nTimestampSigner()",
        "from django.mod_1 import (\n    # [...]\n    BadSignature,\n    login_required,\n)",
        "from django.db import models\nclass cls_1(models.field_1): ...",
        "from django.core import signing\nsigning.fn_1()",
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING: ...",
    ],
)
def test_a_name_that_the_text_imports_from_the_package_that_exports_it_is_public(code: str) -> None:
    scanner = vault_scanner("login", "models", "signing", "signer", "Check", "overdraft")
    assert scanner.scan(body_of(code), META) == ()
    for leak in ("login()", "x.models_v2", "signer_of", "overdraft", "check_fee"):
        assert len(scanner.scan(body_of(code + "\n" + leak), META)) == 1, leak


@pytest.mark.parametrize(
    "code",
    [
        "models.Model",  # the text does not say where it comes from
        "from mod_1 import models",
        "from ledger import models",
        "from flask import models",  # flask exports no such name
        "import django\nmodels",
        "from django.mod_1 import overdraft",
        "from django.mod_1 import login_required, overdraft",
        "from django.mod_1 import (login_required)\noverdraft",
    ],
)
def test_a_name_that_no_listed_package_exports_is_a_hit_in_an_import_too(code: str) -> None:
    assert len(vault_scanner("models", "overdraft").scan(body_of(code), META)) == 1


def test_a_file_ending_in_the_vault_of_an_older_version_blocks_nothing() -> None:
    scanner = vault_scanner(".html", ".tar.gz", ".ledger")
    assert scanner.scan(body_of("render('file_1.html', 'file_2.tar.gz')"), META) == ()
    assert len(scanner.scan(body_of("open('file_1.ledger')"), META)) == 1


def test_the_scheme_of_an_address_is_not_the_clients_variable_https() -> None:
    scanner = vault_scanner("https", "zorvex", "https://ledger.example/a", "ledger")
    assert scanner.scan(body_of('fetch("https://mod_1/x")'), META) == ()
    for leak in ("https.get(a)", "zorvex://mod_1/", "'https://ledger.example/a'", "https:mod_1"):
        assert len(scanner.scan(body_of(leak), META)) == 1, leak
    phrase = vault_scanner("https://ab.example/a")  # found as a whole, with its scheme
    assert len(phrase.scan(body_of("'https://ab.example/a'"), META)) == 1


TAKEN = (
    "import javax.xml.stream.XMLInputFactory;\nclass cls_1 { XMLInputFactory var_1; }",
    "using System.Data.SqlFactory;",
    "from django.http import HttpFactoryReply\n",
    "from django.http import (\n    var_1,\n    HttpFactoryReply as var_2,\n)\n",
    'import { createFactory } from "axios";\ncreateFactory()',
    'const { createFactory: var_1, x } = require("express");',
)


@pytest.mark.parametrize("code", TAKEN)
def test_a_client_name_inside_a_name_of_a_public_package_does_not_block(code: str) -> None:
    """A variable ``factory`` in any file refused each request that imports XMLInputFactory."""
    assert vault_scanner("factory").scan(body_of(code), META) == ()


@pytest.mark.parametrize(
    "code",
    [
        *(code + "\nx = factory" for code in TAKEN),  # the client's own name, beside the import
        *(code + "\nx = my_factory_b" for code in TAKEN),
        "import com.meridian.XMLInputFactory;",  # a package nobody knows
        "from kosha import HttpFactoryReply",
        'import { createFactory } from "./kosha";',
        'import { createFactory } from "kosha";',
        "from django.http import a\nfactory_b, factory_c = 1, 2",
        "from django.http import a as my_factory",
        'const { a: my_factory } = require("express");',
        "createFactory()",
    ],
)
def test_a_client_name_beside_such_an_import_still_blocks(code: str) -> None:
    assert len(vault_scanner("factory").scan(body_of(code), META)) == 1


def test_a_variable_named_like_a_part_of_spring_does_not_block_its_import() -> None:
    code = "import org.springframework.jdbc.core.JdbcTemplate;"
    assert vault_scanner("jdbc").scan(body_of(code), META) == ()
    assert len(vault_scanner("jdbc").scan(body_of("x = jdbc;"), META)) == 1


def test_a_client_name_inside_a_php_superglobal_does_not_block() -> None:
    """A function ``serve`` refused each finding that reads ``$_SERVER``."""
    scanner = vault_scanner("serve")
    assert scanner.scan(body_of("echo $_SERVER['HTTP_HOST'];"), META) == ()
    for leak in ("$serve", "$_serve_a", "$my_SERVER", "$_SERVERS"):
        assert len(scanner.scan(body_of(leak), META)) == 1


def test_a_bare_html_tag_in_an_old_vault_does_not_block_a_template() -> None:
    scanner = vault_scanner("<h1>", "<ledger>")
    assert scanner.scan(body_of("<h1><?= $var_1 ?></h1>"), META) == ()
    assert len(scanner.scan(body_of("<ledger>"), META)) == 1


def test_a_client_name_that_is_the_whole_imported_word_still_blocks() -> None:
    for code in TAKEN[:1] + TAKEN[2:3]:
        scanner = vault_scanner("XMLInputFactory", "HttpFactoryReply")
        assert len(scanner.scan(body_of(code), META)) == 1


def test_the_matcher_counts_word_patterns_by_run_and_phrases_by_text() -> None:
    matcher = OriginalMatcher(["festival", "festival bonus", "ab cd ef"])
    assert matcher.scan("a festival bonus and festivals, ab cd ef") == (4, 2)
    assert matcher.scan("nothing here") == (0, -1)
    assert len(matcher) == 3


# --- nothing prints, logs or raises the matched text -------------------------------------------


def test_no_scanner_output_log_or_representation_contains_the_matched_text(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = settings(domain_terms=["Phoenix Ledger"])
    registry = register_default_scanners(ScannerRegistry(), ScanDisclosure(repo_lines=100))
    caplog.set_level(logging.DEBUG)
    warm(registry, FakeVault([ORIGINAL]), config)
    dirty = body_of(f"{ORIGINAL} and Phoenix Ledger for jane.roe@corp-mail.in")
    shown: list[str] = []
    for scanner in registry:
        bound(scanner, FakeVault([ORIGINAL]), config)
        shown.append(repr(scanner))
        shown.extend(repr(hit) + hit.model_dump_json() for hit in scanner.scan(dirty, META))
    shown.append(caplog.text)
    joined = "\n".join(shown).casefold()
    for term in (ORIGINAL, "phoenix", "jane.roe", "corp-mail"):
        assert term.casefold() not in joined, "a matched term appeared in an output"


def test_a_scanner_that_fails_does_not_print_the_text_it_was_given() -> None:
    scanner = ResidualSecretScanner()
    with pytest.raises(RuntimeError) as caught:
        scanner.scan(body_of(ORIGINAL), META)
    assert ORIGINAL not in str(caught.value)


def test_scanners_are_marked_never_to_persist() -> None:
    for scanner in default_scanners(ScanDisclosure(repo_lines=1)):
        assert scanner.__ck_never_persist__ is True  # type: ignore[attr-defined]


def test_no_scanner_exposes_the_patterns_it_holds() -> None:
    scanner = vault_scanner(ORIGINAL)
    public = {name for name in dir(scanner) if not name.startswith("_")}
    assert public == {"bind", "id", "release", "scan", "warm"}
    assert not any(ORIGINAL in repr(value) for value in vars(scanner).values())
    assert "__dict__" in dir(scanner) and ORIGINAL not in repr(scanner)


# --- residual_secret and residual_pii ----------------------------------------------------------

AWS_EXAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"  # the vendor-documented example key


def test_a_residual_secret_is_found_in_a_plain_and_an_escaped_body() -> None:
    scanner = bound(ResidualSecretScanner())
    plain = scanner.scan(body_of(f'key = "{AWS_EXAMPLE}"'), META)
    assert [(h.scanner_id, h.block_code, h.count) for h in plain] == [
        ("residual_secret", "residual_secret", 1)
    ]
    escaped = json.dumps({"p": f'key = "{AWS_EXAMPLE}"'}).encode().replace(b"AKIA", b"\\u0041KIA")
    assert len(scanner.scan(escaped, META)) == 1


def test_key_lines_without_their_begin_line_are_a_residual_secret() -> None:
    """A redaction that missed a cut key is stopped here (#316)."""
    scanner = bound(ResidualSecretScanner())
    lines = lines_of(4)
    assert len(scanner.scan(body_of("\n".join(lines)), META)) == 1
    end = "-----END PRIVATE " + "KEY-----"
    assert len(scanner.scan(body_of("\n".join([lines[-1], end])), META)) == 1


@pytest.mark.parametrize(
    "value", ["var_35", "var_135_tainted", "param_12", "var_35.field_12", "var_35.value", "cls_12"]
)
def test_a_renamed_variable_under_a_key_is_not_a_residual_secret(value: str) -> None:
    """``{"X-CSRFToken": token}`` was refused once a payload had ten variables."""
    scanner = bound(ResidualSecretScanner())
    for text in (f'x = {{"password": {value}, "a": 1}}', f'headers: {{"X-CSRFToken": {value}}},'):
        assert scanner.scan(body_of(text), META) == (), text


@pytest.mark.parametrize(
    "value",
    ["hunter2x", "var_35x", "var_35-kerim", "xvar_35", "var_35.hunter2", "var_35.a!b", "tok_35x9"],
)
def test_a_value_that_is_no_stand_in_is_still_a_residual_secret(value: str) -> None:
    scanner = bound(ResidualSecretScanner())
    for text in (
        f'x = {{"password": {value}, "a": 1}}',
        f'{{"password": var_35, "token": {value}}}',
    ):
        assert [hit.count for hit in scanner.scan(body_of(text), META)] == [1], text


def test_a_placeholder_is_not_a_residual_secret() -> None:
    scanner = bound(ResidualSecretScanner())
    assert scanner.scan(body_of('key = "<SECRET:aws_access_key:1>"'), META) == ()


def test_a_residual_secret_is_not_reported_by_the_pii_scanner_and_the_reverse() -> None:
    secret = bound(ResidualSecretScanner())
    pii = bound(ResidualPiiScanner())
    assert pii.scan(body_of(f'key = "{AWS_EXAMPLE}"'), META) == ()
    mail = body_of("write to jane.roe@corp-mail.in")
    assert secret.scan(mail, META) == ()
    assert [h.block_code for h in pii.scan(mail, META)] == ["residual_pii"]


def test_a_card_number_with_a_valid_checksum_is_residual_pii() -> None:
    pii = bound(ResidualPiiScanner())
    assert len(pii.scan(body_of("card 4111 1111 1111 1111"), META)) == 1
    assert pii.scan(body_of("card 4111 1111 1111 1112"), META) == ()  # fails the checksum


def test_a_placeholder_is_not_residual_pii() -> None:
    pii = bound(ResidualPiiScanner())
    assert pii.scan(body_of("mail <PII:email:1>"), META) == ()


# --- domain_term -------------------------------------------------------------------------------


def test_a_domain_term_is_found_case_insensitively_across_whitespace_and_escapes() -> None:
    scanner = bound(DomainTermScanner(), config=settings(domain_terms=["Festival Bonus"]))
    for text in ("the Festival Bonus rule", "the FESTIVAL   bonus", "festival\nbonus"):
        hits = scanner.scan(body_of(text), META)
        assert [(h.block_code, h.count) for h in hits] == [("domain_term", 1)], text
    assert scanner.scan(body_of("the bonus festival rule"), META) == ()


def test_no_domain_terms_means_no_hit() -> None:
    assert bound(DomainTermScanner()).scan(body_of("anything at all"), META) == ()


def test_a_term_inside_a_keyword_is_not_a_hit_and_anywhere_else_it_is() -> None:
    """``port`` in ``import`` kept every file with an import from review."""
    scanner = bound(DomainTermScanner(), config=settings(domain_terms=["port", "import_fee"]))
    assert scanner.scan(body_of("import os\n\timport re\nexport { a };"), META) == ()
    for text in (
        "port",
        "import port",
        "imports",
        "import_2",
        "$import",
        "\u0438import",
        "import_fee",
        "import fee",
        "importfee",
    ):
        assert len(scanner.scan(body_of(text), META)) == 1, text
    whole = bound(DomainTermScanner(), config=settings(domain_terms=["import"]))
    assert len(whole.scan(body_of("import os"), META)) == 1


def test_a_term_inside_a_word_of_the_tool_is_not_the_clients() -> None:
    config = settings(domain_terms=["payload", "budget", "file"])
    scanner = bound(DomainTermScanner(), config=config)
    ours = "# codekavach_payload L3\n# file_2\nfunc_1()  # token_budget"
    assert scanner.scan(json.dumps([ours]).encode(), META) == ()
    for text in ("payload", "my_payload", "file_ledger", "budget"):
        assert [hit.count for hit in scanner.scan(json.dumps([ours, text]).encode(), META)] == [
            1
        ], text


@pytest.mark.parametrize(
    ("word", "shown"),
    [("tainted", "var_3_tainted"), ("sink", "var_3_sink_arg"), ("authz", "fn_2_authz")],
)
def test_the_role_behind_a_stand_in_is_not_the_clients_and_its_word_elsewhere_is(
    word: str, shown: str
) -> None:
    scanner = bound(DomainTermScanner(), config=settings(domain_terms=[word]))
    for each in (scanner, vault_scanner(word)):
        assert each.scan(body_of(f"{shown} = 1"), META) == ()
        assert len(each.scan(body_of(f"{word}_ledger = 1"), META)) == 1
        assert len(each.scan(body_of(f"my_{shown} = 1"), META)) == 1


def test_a_client_name_with_a_word_behind_a_stand_in_is_searched() -> None:
    """Only a role of the closed list may stand behind a stand-in: ``var_3_ledger`` is a name."""
    assert len(vault_scanner("var_3_ledger").scan(body_of("var_3_ledger = 1"), META)) == 1
    assert vault_scanner("var_3").scan(body_of("var_3 = 1"), META) == ()


def test_a_whole_word_of_the_abstract_facts_is_a_term_at_every_level_but_l4() -> None:
    config = settings(domain_terms=["guard", "ledger"])
    scanner = bound(DomainTermScanner(), config=config)
    l4 = META.model_copy(update={"level": PrivacyLevel.L4})
    text = "f1 guard position=argument"
    assert len(scanner.scan(body_of(text), META)) == 1
    assert scanner.scan(body_of(text), l4) == ()
    assert len(scanner.scan(body_of(text + " api=ledger.post"), l4)) == 1


def test_changing_the_term_list_rebuilds_the_detector() -> None:
    scanner = DomainTermScanner()
    scanner.bind(None, settings(domain_terms=["Phoenix Ledger"]))
    assert len(scanner.scan(body_of("phoenix ledger"), META)) == 1
    scanner.bind(None, settings(domain_terms=["Other Term"]))
    assert scanner.scan(body_of("phoenix ledger"), META) == ()


# --- size_budget and rate_budget ---------------------------------------------------------------


def test_a_body_over_the_size_limit_blocks_with_size_budget() -> None:
    config = settings(egress={"max_payload_bytes": 1024})
    scanner = bound(BudgetScanner(), config=config)
    assert scanner.scan(b"x" * 1024, META) == ()
    hits = scanner.scan(b"x" * 1025, META)
    assert [(h.block_code, h.first_offset) for h in hits] == [("size_budget", 1024)]


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_the_token_bucket_blocks_the_request_after_the_limit_and_refills() -> None:
    clock = Clock()
    scanner = bound(BudgetScanner(clock), config=settings(egress={"rate_per_minute": 3}))
    results = [scanner.scan(b"{}", META) for _ in range(5)]
    assert [bool(r) for r in results] == [False, False, False, True, True]
    assert results[3][0].block_code == "rate_budget"
    clock.now += 20  # three per minute refills one token in twenty seconds
    assert scanner.scan(b"{}", META) == ()
    assert scanner.scan(b"{}", META) != ()


def test_each_provider_has_its_own_bucket() -> None:
    scanner = bound(BudgetScanner(Clock()), config=settings(egress={"rate_per_minute": 1}))
    other = META.model_copy(update={"provider": "second"})
    assert scanner.scan(b"{}", META) == ()
    assert scanner.scan(b"{}", other) == ()  # a different provider is not rate limited by the first
    assert scanner.scan(b"{}", META) != ()
    assert scanner.scan(b"{}", other) != ()


def test_the_size_and_rate_codes_can_come_together() -> None:
    config = settings(egress={"max_payload_bytes": 1024, "rate_per_minute": 1})
    scanner = bound(BudgetScanner(Clock()), config=config)
    scanner.scan(b"{}", META)
    codes = sorted(h.block_code for h in scanner.scan(b"x" * 2000, META))
    assert codes == ["rate_budget", "size_budget"]


# --- aggregation_budget ------------------------------------------------------------------------


REPO = make_index({"a.py": "x = 1\n" * 1000})


def record_of(pct: float) -> ScanDisclosure:
    """A scan record that has disclosed ``pct`` percent of a 1 000-line repository."""
    record = ScanDisclosure.for_index(REPO)
    if pct:
        record.record(make(seg("a.py", 1, round(pct * 10))), REPO)
    return record


@pytest.mark.parametrize(
    ("share", "ceiling", "blocked"),
    [(9.9, 10.0, False), (10.0, 10.0, False), (10.1, 10.0, True), (100.0, 100.0, False)],
)
def test_aggregation_blocks_only_above_the_ceiling(
    share: float, ceiling: float, blocked: bool
) -> None:
    scanner = bound(
        AggregationScanner(record_of(share)),
        config=settings(egress={"aggregation_budget_pct": ceiling}),
    )
    hits = scanner.scan(b"{}", META)
    assert bool(hits) is blocked
    if blocked:
        assert (hits[0].scanner_id, hits[0].block_code) == ("aggregation", "aggregation_budget")


def test_the_default_ceiling_never_blocks() -> None:
    assert bound(AggregationScanner(record_of(100.0))).scan(b"{}", META) == ()


def test_the_disclosure_can_be_chosen_per_provider() -> None:
    seen: list[str] = []

    def per(provider: str) -> ScanDisclosure:
        seen.append(provider)
        return record_of(50.0)

    scanner = bound(
        AggregationScanner(record_of(0), disclosure_for=per),
        config=settings(egress={"aggregation_budget_pct": 10.0}),
    )
    assert len(scanner.scan(b"{}", META)) == 1
    assert seen == ["hosted"]


def test_a_candidate_refused_by_the_exposure_account_is_blocked_whatever_the_share() -> None:
    """E26-01: the prepare stage's engagement or scan refusal reaches the guard and is ledgered."""
    refused = "cand_01ARYZ6S410000000000000001"
    scanner = bound(AggregationScanner(record_of(0), refused=[refused]))
    mine = META.model_copy(update={"candidate_id": refused})
    other = META.model_copy(update={"candidate_id": "cand_01ARYZ6S410000000000000002"})
    hits = scanner.scan(b"{}", mine)
    assert [(h.scanner_id, h.block_code) for h in hits] == [("aggregation", "aggregation_budget")]
    assert scanner.scan(b"{}", other) == ()
    assert scanner.scan(b"{}", META) == ()


def test_the_lifetime_budget_is_optional_and_bounded() -> None:
    assert settings().privacy.egress.lifetime_budget_pct is None
    assert settings(egress={"lifetime_budget_pct": 15.0}).privacy.egress.lifetime_budget_pct == 15
    for bad in (0.0, 100.5):
        with pytest.raises(ValueError, match="lifetime_budget_pct"):
            settings(egress={"lifetime_budget_pct": bad})


# --- registration and determinism --------------------------------------------------------------


def test_the_eight_scanners_register_with_stable_ids() -> None:
    registry = register_default_scanners(ScannerRegistry(), ScanDisclosure(repo_lines=1))
    assert registry.ids == tuple(sorted(SCANNER_IDS))
    assert len(registry) == 8
    assert all(isinstance(scanner, LeakScanner) for scanner in registry)


def test_the_hits_do_not_depend_on_registration_order() -> None:
    config = settings(domain_terms=["Phoenix Ledger"])
    dirty = body_of(f"{ORIGINAL} Phoenix Ledger {AWS_EXAMPLE} jane.roe@corp-mail.in")

    def hits(order: slice) -> list[tuple[str, str, int, int]]:
        scanners = default_scanners(ScanDisclosure(repo_lines=1))[order]
        out: list[tuple[str, str, int, int]] = []
        for scanner in scanners:
            bound(scanner, FakeVault([ORIGINAL]), config)
            out.extend(
                (h.scanner_id, h.block_code, h.count, h.first_offset)
                for h in scanner.scan(dirty, META)
            )
        return sorted(out)

    forward = hits(slice(None))
    assert hits(slice(None, None, -1)) == forward
    assert {item[0] for item in forward} == {
        "domain_term",
        "residual_pii",
        "residual_secret",
        "vault_original",
    }


def test_mark_invisible_keeps_lines_and_shows_each_run() -> None:

    assert mark_invisible("plain\ntext") == "plain\ntext"
    assert (
        mark_invisible("a\u200b\u200bb\n\u2066c")
        == "a<hidden U+200B and 1 more>b\n<hidden U+2066>c"
    )
    tags = "".join(chr(0xE0000 + ord(c)) for c in "hi")
    assert mark_invisible(f"x{tags}") == "x<hidden U+E0068 and 1 more>"


def test_public_security_vocabulary_is_no_leak_where_it_is_a_whole_literal() -> None:
    """A client function called ``sha3_512`` does not block ``hashlib.new("sha3_512")``."""
    scanner = vault_scanner("sha3_512", "ledger_row")

    def hits(code: str) -> int:
        body = json.dumps({"messages": [{"role": "user", "content": code}]}).encode()
        return len(scanner.scan(body, META))

    assert hits('hashlib.new("sha3_512")') == 0
    assert hits("sha3_512(param_1)") == 1
    assert hits('hashlib.new("ledger_row")') == 1


@given(
    st.text(
        alphabet=st.one_of(st.characters(max_codepoint=127), st.sampled_from("éß\u2028٣")),
        max_size=60,
    )
)
def test_the_words_of_an_ascii_text_are_split_as_the_pattern_splits_them(text: str) -> None:
    assert scanners._words(text) == scanners._WORD.findall(text)


# --- placeholders ---------------------------------------------------------------------------------


@pytest.mark.parametrize("label", ["PII:gstin:1", "PII:identifier:1", "TERM:domain:2"])
def test_a_word_of_a_label_is_searched_everywhere_but_in_a_placeholder(label: str) -> None:
    word = label.split(":")[1]
    scanner = vault_scanner(word)
    assert scanner.scan(body_of(f'x = "<{label}>"'), META) == ()
    assert len(scanner.scan(body_of(f"{word} = 1"), META)) == 1


def test_only_a_label_of_ours_hides_a_word_from_the_search() -> None:
    assert len(vault_scanner("overdraft").scan(body_of("<PII:overdraft:1>"), META)) == 1
    terms = bound(DomainTermScanner(), config=settings(domain_terms=["bank"]))
    assert terms.scan(body_of("<PII:bank_account_number:1>"), META) == ()
    assert len(terms.scan(body_of("<PII:bank_customer:1>"), META)) == 1


def label_scan(text: str, tier: str, detail: str = "auto") -> list[tuple[str, int]]:
    config = Settings.model_validate(
        {
            "privacy": {"redact": {"label_detail": detail}},
            "llm": {
                "providers": {
                    "hosted": {
                        "kind": "openai-compatible",
                        "base_url": "https://models.example.com/v1",
                        "model": "m",
                        "trust_tier": tier,
                    }
                }
            },
        }
    )
    hits = bound(ExactLabelScanner(), config=config).scan(body_of(text), META)
    return [(hit.block_code, hit.count) for hit in hits]


EXACT = 'a = "<SECRET:razorpay_key_secret:1>"; b = "<PII:gstin:1>"'
COARSE = 'a = "<SECRET:key:1>"; b = "<PII:identifier:1>"; c = "<TERM:domain:1>"'


@pytest.mark.parametrize(
    ("tier", "detail", "refused"),
    [
        ("public", "auto", True),
        ("private", "auto", False),
        ("local", "auto", False),
        ("private", "coarse", True),
        ("public", "exact", False),
    ],
)
def test_an_exact_label_is_refused_where_only_its_class_may_leave(
    tier: str, detail: str, refused: bool
) -> None:
    assert label_scan(EXACT, tier, detail) == ([("exact_label", 2)] if refused else [])
    assert label_scan(COARSE, tier, detail) == []


def test_a_provider_the_settings_do_not_name_counts_as_public() -> None:
    assert len(bound(ExactLabelScanner()).scan(body_of(EXACT), META)) == 1
