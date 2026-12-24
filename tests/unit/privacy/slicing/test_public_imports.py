"""A slice that had no room for its imports still says which public package a name is (#253).

``sqlite3.connect`` was sent as ``var_43.connect``: the import line had been dropped, so nothing
in the payload bound the name and it passed for a variable of the client.
"""

import re

import pytest

from codekavach.config.models.root import Settings
from codekavach.core.models import (
    CodeRegion,
    CodeSlice,
    Language,
    PrivacyLevel,
    SegmentRole,
    SliceSegment,
    StubReason,
)
from codekavach.core.models.text import RawCode
from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.redact.numbering import PlaceholderNumbering
from codekavach.privacy.sanitise import Sanitiser
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.public_imports import with_public_imports
from tests.support.factories import SCAN_ID, make_candidate
from tests.support.payload import SALT, segment, slice_of, stub, unredacted
from tests.support.slicing import make_index

pytestmark = pytest.mark.privacy

STORE = """\
import contextlib
import sqlite3
from collections.abc import Iterator, Mapping
from hashlib import md5 as ledger_digest
from ledger.words import plain
import unheard_of


def opened(path: Mapping) -> Iterator:
    with contextlib.suppress(sqlite3.Error):
        plain(unheard_of)
        yield sqlite3.connect(ledger_digest(path))
"""


def body_of(index: ParseIndex, path: str, language: Language, source: str, first: int) -> CodeSlice:
    lines = source.rstrip("\n").split("\n")
    primary = SliceSegment(
        path=path,
        region=CodeRegion(start_line=first, end_line=len(lines)),
        text=RawCode("\n".join(lines[first - 1 :])),
        role=SegmentRole.PRIMARY,
    )
    return with_public_imports(slice_of(primary, language=language), index)


def added(slice_: CodeSlice) -> list[str]:
    return [s.signature.expose() for s in slice_.stubs if s.reason is StubReason.IMPORT_CONTEXT]


def payload(slice_: CodeSlice) -> str:
    result = Pseudonymiser().process(
        slice_, unredacted(slice_), salt=SALT, level=PrivacyLevel.L3, scan_id=SCAN_ID
    )
    return result.payload.text.expose()


def test_the_public_imports_are_added_and_no_other() -> None:
    slice_ = body_of(make_index({"store.py": STORE}), "store.py", Language.PYTHON, STORE, 9)
    assert added(slice_) == [
        "import contextlib",
        "import sqlite3",
        "from collections.abc import Iterator, Mapping",
        "from hashlib import md5 as ledger_digest",
    ]
    text = payload(slice_)
    assert "sqlite3.connect(" in text
    assert re.search(r"with contextlib\.\w+\(sqlite3\.Error\)", text)
    assert re.search(r"from hashlib import md5 as \w+_\d+\n", text)
    for private in ("ledger", "plain", "unheard"):
        assert private not in text


def test_an_import_that_the_slice_holds_is_not_repeated() -> None:
    index = make_index({"store.py": STORE})
    assert added(body_of(index, "store.py", Language.PYTHON, STORE, 1)) == []


def test_a_name_in_the_signature_of_a_stub_counts_as_used() -> None:
    caller = "from store import connect\n\n\ndef f():\n    return connect()\n"
    store = "import sqlite3\n\n\ndef connect() -> sqlite3.Connection:\n    return None\n"
    index = make_index({"app.py": caller, "store.py": store})
    slice_ = body_of(index, "app.py", Language.PYTHON, caller, 4)
    signature = "# cross_file\ndef connect() -> sqlite3.Connection: ..."
    slice_ = slice_.model_copy(
        update={"stubs": (stub("connect", signature, path="store.py", line=4),)}
    )
    slice_ = with_public_imports(slice_, index)
    assert added(slice_) == ["import sqlite3"]
    assert "-> sqlite3.Connection: ..." in payload(slice_)


SOURCES = {
    Language.JAVASCRIPT: (
        "a.js",
        "import fs, { readFile, writeFile as store } from 'fs';\n"
        "import * as cp from 'child_process';\n"
        "function f(a) {\n  cp.exec(a);\n  readFile(a, store);\n  return fs.existsSync(a);\n}\n",
        3,
        [
            'import fs from "fs";',
            'import { readFile, writeFile as store } from "fs";',
            'import * as cp from "child_process";',
        ],
    ),
    Language.JAVA: (
        "A.java",
        "import java.sql.Connection;\nimport in.marigold.Ledger;\n"
        "class A {\n  void f(Connection c, Ledger l) { }\n}\n",
        3,
        ["import java.sql.Connection;"],
    ),
    Language.GO: (
        "a.go",
        'package a\n\nimport (\n\t"os/exec"\n\tout "fmt"\n\t"marigold.in/ledger"\n)\n\n'
        "func f(a string) {\n\tout.Println(exec.Command(a), ledger.All)\n}\n",
        9,
        ['import "os/exec"', 'import out "fmt"'],
    ),
}


@pytest.mark.parametrize("language", sorted(SOURCES))
def test_the_line_is_written_in_the_language_of_the_file(language: Language) -> None:
    path, source, first, expected = SOURCES[language]
    slice_ = body_of(make_index({path: source}), path, language, source, first)
    assert added(slice_) == expected
    assert "arigold" not in payload(slice_)


@pytest.mark.parametrize(
    ("level", "lines"), [(PrivacyLevel.L1, 0), (PrivacyLevel.L2, 1), (PrivacyLevel.L3, 1)]
)
def test_the_lines_are_sent_where_names_are_replaced(level: PrivacyLevel, lines: int) -> None:
    source = "import sqlite3\n\n\ndef opened(path):\n    return sqlite3.connect(path)\n"
    body = segment("store.py", 4, source.split("\n")[3:5])
    sanitiser = Sanitiser(
        settings=Settings(),
        registry=DetectorRegistry(),
        numbering=PlaceholderNumbering(SALT),
        engine=Pseudonymiser(),
        salt=SALT,
        scan_id=str(SCAN_ID),
        index=make_index({"store.py": source}),
    )
    payload, _ = sanitiser.run(
        make_candidate(), slice_of(body), level, generator=PseudonymGenerator(SALT)
    )
    text = payload.text.expose()
    assert text.count("import sqlite3") == lines
    assert "sqlite3.connect(" in text
