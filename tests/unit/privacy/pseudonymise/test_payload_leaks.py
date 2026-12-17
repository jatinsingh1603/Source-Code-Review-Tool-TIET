"""Regression tests for client text that reached an L3 payload in clear.

Each test builds a small synthetic slice, runs the whole pseudonymiser and asserts that the
client's words are absent from the payload. Every one of them failed before its fix.
"""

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
    assert 'field_2="hdr">' in text or '="hdr">' in text
    assert "{var_" in text
    assert "</" in text

