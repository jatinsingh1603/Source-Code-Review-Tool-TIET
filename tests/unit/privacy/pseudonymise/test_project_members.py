"""A call that names a function of the project carries the token of that function (#253).

``accounts.close(conn, id)`` kept ``close``, a public name, while the project's own ``close`` was
renamed further down in the same payload, so nobody could tell that the two are one function.
"""

import re

import pytest

from codekavach.core.models import Language, PrivacyLevel, Stub
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from tests.support.factories import SCAN_ID
from tests.support.payload import SALT, segment, slice_of, stub, unredacted

pytestmark = pytest.mark.privacy

PY_STUB = "def close(conn, account_id): ..."
JS_STUB = "function close(conn, id) {}"


def payload(language: Language, path: str, source: str, *stubs: Stub) -> str:
    slice_ = slice_of(segment(path, 5, source.split("\n")), language=language, stubs=stubs)
    result = Pseudonymiser().process(
        slice_, unredacted(slice_), salt=SALT, level=PrivacyLevel.L3, scan_id=SCAN_ID
    )
    return result.payload.text.expose()


def python_calls(head: str, base: str = "accounts") -> str:
    return f"{head}def f(conn, i):\n    {base}.close(conn, i)\n    conn.close()"


def script_calls(head: str, base: str = "accounts") -> str:
    return f"{head}\nfunction f(conn, i) {{\n  {base}.close(conn, i);\n  conn.close();\n}}"


# name: (language, path of the caller, its code, the stub)
LINKED = {
    "python-import": (
        Language.PYTHON,
        "app/handlers.py",
        python_calls("import accounts\n\n\n"),
        stub("close", PY_STUB, path="app/accounts.py", line=3),
    ),
    "python-from-import": (
        Language.PYTHON,
        "app/handlers.py",
        python_calls("from app import accounts\n\n\n"),
        stub("close", PY_STUB, path="app/accounts.py", line=3),
    ),
    "python-alias": (
        Language.PYTHON,
        "app/handlers.py",
        python_calls("import accounts as acc\n\n\n", "acc"),
        stub("close", PY_STUB, path="app/accounts.py", line=3),
    ),
    "python-import-outside-the-slice": (
        Language.PYTHON,
        "app/handlers.py",
        python_calls(""),
        stub("close", PY_STUB, path="app/accounts.py", line=3),
    ),
    "python-own-method": (
        Language.PYTHON,
        "app/store.py",
        "def f(self, conn):\n    self.close()\n    conn.close()",
        stub("Store.close", "def close(self): ...", path="app/store.py", line=3),
    ),
    "javascript-require": (
        Language.JAVASCRIPT,
        "src/handlers.js",
        script_calls("const accounts = require('./accounts');"),
        stub("close", JS_STUB, path="src/accounts.js", line=3),
    ),
    "javascript-path-alias": (
        Language.JAVASCRIPT,
        "src/handlers.js",
        script_calls("import * as accounts from '@/lib/accounts';"),
        stub("close", JS_STUB, path="src/lib/accounts.js", line=3),
    ),
    "typescript-namespace-import": (
        Language.TYPESCRIPT,
        "src/handlers.ts",
        script_calls("import * as acc from './accounts';", "acc").replace(
            "(conn, i) {", "(conn: any, i: any) {"
        ),
        stub("close", "function close(conn: any, id: any) {}", path="src/accounts.ts", line=3),
    ),
    "javascript-own-method": (
        Language.JAVASCRIPT,
        "src/store.js",
        "function f(conn) {\n  this.close();\n  conn.close();\n}",
        stub("Store.close", "function close() {}", path="src/store.js", line=3),
    ),
}


@pytest.mark.parametrize("case", sorted(LINKED))
def test_the_call_and_the_definition_carry_one_token(case: str) -> None:
    language, path, source, definition = LINKED[case]
    text = payload(language, path, source, definition)
    name = re.findall(r"(?:def|function) (\w+)\(", text)[-1]
    assert name.startswith("fn_")
    assert re.search(rf"\.{name}\(", text)
    assert len(re.findall(r"param_\d+\.close\(\)", text)) == 1  # an object of unknown type


CSHARP = """\
class A {
  void F(SqlConnection c) {
    this.Close();
    Accounts.Close(c);
    c.Close();
  }
}"""


def test_a_static_call_and_an_own_call_in_csharp_are_linked() -> None:
    text = payload(
        Language.CSHARP,
        "A.cs",
        CSHARP,
        stub("Accounts.Close", "void Close(SqlConnection c) {}", path="Accounts.cs", line=3),
        stub("A.Close", "void Close() {}", path="A.cs", line=30),
    )
    name = re.findall(r"^void (\w+)\(", text, re.MULTILINE)[0]
    assert re.search(rf"this\.{name}\(\);\n +\w+\.{name}\(", text)
    assert re.search(r"param_\d+\.Close\(\)", text)


@pytest.mark.parametrize(
    "source",
    [
        "def f(accounts, i):\n    accounts.close(i)",
        "def f(i):\n    accounts = connect()\n    accounts.close(i)",
        "def f(app, i):\n    app.accounts.close(i)",
        "import sqlite3 as accounts\n\n\ndef f(i):\n    accounts.close(i)",
    ],
    ids=["parameter", "local", "attribute", "public-package"],
)
def test_an_object_that_only_shares_the_name_of_the_file_is_not_linked(source: str) -> None:
    text = payload(
        Language.PYTHON, "app/h.py", source, stub("close", PY_STUB, path="app/accounts.py", line=3)
    )
    assert ".close(" in text


def test_a_public_method_stays_when_the_payload_holds_no_definition_of_it() -> None:
    text = payload(Language.PYTHON, "app/h.py", python_calls("import accounts\n\n\n"))
    assert text.count(".close(") == 2


def test_the_keywords_of_a_linked_call_follow_the_parameters() -> None:
    source = "import accounts\n\n\ndef f(conn, i):\n    accounts.close(conn, timeout=i)"
    text = payload(
        Language.PYTHON,
        "app/h.py",
        source,
        stub("close", "def close(conn, timeout): ...", path="app/accounts.py", line=3),
    )
    parameter = re.findall(r"^def fn_\d+\(\w+, (\w+)\): \.\.\.$", text, re.MULTILINE)[0]
    assert f", {parameter}=param_" in text
