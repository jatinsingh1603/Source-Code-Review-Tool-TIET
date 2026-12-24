"""Regression tests for client text that reached an L3 payload in clear.

Each test builds a small synthetic slice, runs the whole pseudonymiser and asserts that the
client's words are absent from the payload. Every one of them failed before its fix.
"""

import re

import pytest

from codekavach.core.models import Language, PrivacyLevel
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from tests.support.factories import SCAN_ID
from tests.support.payload import SALT, segment, slice_of, unredacted

pytestmark = pytest.mark.privacy

L3 = PrivacyLevel.L3


def payload_of(source: str, language: Language, path: str) -> str:
    slice_ = slice_of(segment(path, 1, source.splitlines()), language=language)
    result = Pseudonymiser().process(
        slice_, unredacted(slice_, L3), salt=SALT, level=L3, scan_id=SCAN_ID
    )
    return result.payload.text.expose()


# --- JSX text content -------------------------------------------------------------------------

JSX = """\
function Banner(props) {
  const total = props.amount;
  return <div className="hdr">Welcome to KavachBank premium lounge {total}</div>;
}
const Card = () => (
  <section>
    <h1>Festival bonus for premium borrowers</h1>
    <p>
      Disbursement closes soon
    </p>
  </section>
);
"""


@pytest.mark.parametrize(
    "word", ["Welcome", "KavachBank", "premium", "lounge", "Festival", "borrowers", "Disbursement"]
)
def test_jsx_text_between_tags_is_shaped(word: str) -> None:
    text = payload_of(JSX, Language.JAVASCRIPT, "banner.jsx")
    assert word not in text


def test_shaping_jsx_text_keeps_the_markup_and_the_expressions() -> None:
    text = payload_of(JSX, Language.JAVASCRIPT, "banner.jsx")
    assert re.search(r'="const_\d+">', text)  # the class name, short as it is, is a client word
    assert "{var_" in text
    assert "</" in text


# --- client-chosen aliases of public imports ----------------------------------------------------

PY_ALIASES = """\
import hashlib as kavach_vault_hasher
from os import path as borrower_paths
from json import dumps as festival_dump


def disburse(amount):
    digest = kavach_vault_hasher.sha256(b"x").hexdigest()
    return festival_dump({"d": digest, "p": borrower_paths.join("a", "b")}, indent=2)
"""

JS_ALIASES = """\
import * as kavachCrypto from 'crypto';
import { createHash as makeLoanDigest } from 'crypto';
const borrowerFs = require('fs');
const { writeFile: persistLedger } = require('fs');
function disburse(amount) {
  persistLedger('x', kavachCrypto.randomUUID());
  return makeLoanDigest('sha256').digest('hex') + borrowerFs.sep;
}
"""

GO_ALIASES = """\
package main

import (
\tborrowerFmt "fmt"
\t"strings"
)

func disburse(amount int) {
\tborrowerFmt.Println(strings.ToUpper("x"))
}
"""


ALIAS_SOURCES = {
    Language.PYTHON: (PY_ALIASES, "ledger.py"),
    Language.JAVASCRIPT: (JS_ALIASES, "ledger.js"),
    Language.GO: (GO_ALIASES, "ledger.go"),
}


@pytest.mark.parametrize(
    ("language", "alias"),
    [
        (Language.PYTHON, "kavach_vault_hasher"),
        (Language.PYTHON, "borrower_paths"),
        (Language.PYTHON, "festival_dump"),
        (Language.JAVASCRIPT, "kavachCrypto"),
        (Language.JAVASCRIPT, "makeLoanDigest"),
        (Language.JAVASCRIPT, "borrowerFs"),
        (Language.JAVASCRIPT, "persistLedger"),
        (Language.GO, "borrowerFmt"),
    ],
)
def test_a_client_alias_of_a_public_import_is_renamed(language: Language, alias: str) -> None:
    source, path = ALIAS_SOURCES[language]
    assert alias not in payload_of(source, language, path)


def test_the_public_names_behind_an_alias_stay() -> None:
    text = payload_of(PY_ALIASES, Language.PYTHON, "ledger.py")
    assert "import hashlib as " in text
    assert "from os import path as " in text
    assert "from json import dumps as " in text
    assert ".sha256(" in text
    assert ".join(" in text
    assert "indent=2" in text


def test_the_public_member_behind_a_javascript_alias_stays() -> None:
    text = payload_of(JS_ALIASES, Language.JAVASCRIPT, "ledger.js")
    assert "{ createHash as " in text
    assert "{ writeFile: " in text
    assert ".randomUUID()" in text


def test_an_import_that_binds_its_own_name_keeps_it() -> None:
    source = "import json\nfrom os import path\nimport numpy as np\n\n\ndef f(x):\n"
    source += "    return json.dumps(path.join(x)), np\n"
    text = payload_of(source, Language.PYTHON, "keep.py")
    assert "import json" in text
    assert "from os import path" in text
    assert "json.dumps(path.join(" in text
