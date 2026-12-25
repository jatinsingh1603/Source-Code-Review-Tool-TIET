"""A module of the standard library stays readable, and a client name that equals one is no leak.

``import { exec } from "node:child_process"`` and ``xml.etree.ElementTree`` were replaced, so the
model could not tell which library is called. A C file with ``#include <curl/curl.h>`` and a
variable ``curl`` was refused as a whole, because the word was found in the path of the header.
"""

import json
import re

import pytest

from codekavach.core.models import Language, PrivacyLevel
from codekavach.parsing.imports import (
    node_builtin_names,
    python_stdlib_names,
    python_stdlib_submodules,
)
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.allowlist import (
    blank_standard_imports,
    imported_public_words,
)
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from tests.support.factories import SCAN_ID
from tests.support.payload import SALT, segment, slice_of, unredacted

pytestmark = pytest.mark.privacy


def sent(language: Language, source: str) -> str:
    slice_ = slice_of(segment("app/a", 5, source.split("\n")), language=language)
    result = Pseudonymiser().process(
        slice_, unredacted(slice_), salt=SALT, level=PrivacyLevel.L3, scan_id=SCAN_ID
    )
    return result.payload.text.expose()


@pytest.mark.parametrize("name", sorted(node_builtin_names()))
def test_a_module_of_node_is_named_as_written(name: str) -> None:
    source = (
        f'import a from "node:{name}";\nconst b = require("{name}");\n'
        f'const c = await import("node:{name}");'
    )
    for language in (Language.JAVASCRIPT, Language.TYPESCRIPT):
        text = sent(language, source)
        assert text.count(f'"node:{name}"') == 2
        assert f'require("{name}")' in text


@pytest.mark.parametrize("path", ["node:marigold", "node:fs/marigold", "./child_process", "~/fs"])
def test_a_path_that_only_looks_like_a_module_of_node_is_replaced(path: str) -> None:
    text = sent(Language.JAVASCRIPT, f'import a from "{path}";')
    assert path not in text
    assert "marigold" not in text


@pytest.mark.parametrize("name", sorted(python_stdlib_submodules()))
def test_a_module_below_a_standard_package_is_named_as_written(name: str) -> None:
    top, _, last = name.rpartition(".")
    text = sent(
        Language.PYTHON,
        f"import {name}\nimport {name} as ab\nfrom {top} import {last}\n"
        f"\n\ndef f(a):\n    return {name}.run(a)",
    )
    assert f"import {name}\n" in text
    assert f"import {name} as ab\n" in text
    assert f"from {top} import {last}\n" in text
    assert f"return {name}." in text


@pytest.mark.parametrize(
    "module", ["xml.marigold", "json.marigold.decoder", "marigold.etree", "xml.dom.marigold"]
)
def test_a_name_that_the_library_does_not_have_is_replaced(module: str) -> None:
    text = sent(Language.PYTHON, f"import {module}\n\n\ndef f(a):\n    return {module}.run(a)")
    assert "marigold" not in text
    assert "etree" not in text


def test_the_submodules_belong_to_standard_packages() -> None:
    assert {name.split(".")[0] for name in python_stdlib_submodules()} <= python_stdlib_names()
    assert not [name for name in python_stdlib_submodules() if re.search(r"\._|\btests?\b", name)]


@pytest.mark.parametrize(
    "name",
    [
        "org.xml.sax.InputSource",
        "org.w3c.dom.Document",
        "javax.xml.parsers.DocumentBuilderFactory",
        "jakarta.ws.rs.core.Response",
    ],
)
def test_the_public_interfaces_of_java_are_named_as_written(name: str) -> None:
    for language, end in ((Language.JAVA, ";\nclass A { }"), (Language.KOTLIN, "\nval b = 1")):
        assert f"import {name}{end[:1]}" in sent(language, f"import {name}{end}")


def test_the_calls_of_a_database_client_in_c_are_named_as_written() -> None:
    source = (
        "#include <sqlite3.h>\nint f(sqlite3 *a, char *q) { return sqlite3_exec(a, q, 0, 0, 0); }"
    )
    for language in (Language.C, Language.CPP):
        text = sent(language, source)
        assert "return sqlite3_exec(" in text


def test_the_namespace_of_the_sql_server_driver_is_named_as_written() -> None:
    source = "class A { object F(string q) { return new System.Data.SqlClient.SqlCommand(q); } }"
    assert ".SqlClient.SqlCommand(" in sent(Language.CSHARP, source)


# --- a client name that equals a word of a public path ---------------------------------------

HEADERS = {
    "curl/curl.h": "curl",
    "mysql/mysql.h": "mysql",
    "sqlite3.h": "sqlite3",
    "yaml.h": "yaml",
    "signal.h": "signal",
    "string.h": "string",
}


@pytest.mark.parametrize("language", [Language.C, Language.CPP])
@pytest.mark.parametrize("header", sorted(HEADERS))
def test_a_variable_named_like_a_public_header_does_not_stop_the_file(
    header: str, language: Language
) -> None:
    name = HEADERS[header]
    text = sent(
        language, f"#include <{header}>\nint f(char *{name}, char *q) {{ return g({name}); }}"
    )
    assert f"#include <{header}>" in text


def test_a_variable_named_like_a_module_of_node_is_replaced() -> None:
    text = sent(
        Language.JAVASCRIPT,
        'const a = require("node:events");\nfunction f(events) { return a(events); }',
    )
    assert text.count("events") == 1


BLANKED = {
    'const a = require("events");': "events",
    "import a from 'node:events';": "events",
    'require "json"\n': "json",
    "#include <signal.h>\n": "signal",
    "#  include_next < curl/curl.h >\n": "curl",
}


@pytest.mark.parametrize("text", sorted(BLANKED))
def test_the_path_is_blanked_as_written_and_inside_a_request(text: str) -> None:
    for view in (f"x\n{text}", json.dumps(f"x\n{text}")):
        blanked = blank_standard_imports(view)
        assert len(blanked) == len(view)
        assert BLANKED[text] not in blanked


@pytest.mark.parametrize(
    "text",
    [
        "events = 1",
        'a = "events"',
        'emit("events")',
        'require("./events")',
        'require("json/marigold")',
        'import "marigold/events"',
        "#include <marigold/signal.h>",
        '#include "signal.h"',
        "if (a <signal.h> b)",
    ],
)
def test_a_word_anywhere_else_is_still_found(text: str) -> None:
    blanked = blank_standard_imports(text)
    for word in ("events", "marigold", "signal"):
        assert (word in blanked) == (word in text)


def test_a_module_of_node_is_known_in_a_request_with_its_prefix() -> None:
    assert "events" in imported_public_words('import a from "node:events"', ())
    assert "marigold" not in imported_public_words('import a from "node:marigold"', ())


def test_a_name_beside_the_header_still_stops_the_file() -> None:
    """The check itself must hold: only the path is not searched."""
    from codekavach.privacy.pseudonymise.engine import _check_survival  # noqa: PLC0415
    from codekavach.privacy.pseudonymise.generator import PseudonymKind  # noqa: PLC0415

    names = ((PseudonymKind.VAR, "signal", "var_1"),)
    _check_survival(blank_standard_imports("#include <signal.h>"), names, frozenset())
    with pytest.raises(PseudonymError):
        _check_survival(blank_standard_imports("#include <signal.h>\nsignal"), names, frozenset())
