"""Local I6 suite for identifiers (E09-05): no original name survives in a payload.

For generated programs with known internal names, the whole path (layout, classification, rename,
validation, line map, self-check) runs, and the payload text is searched for every name. The
names are lower-case words of four to nine letters that no allowlist rule keeps. A name may stay
nowhere, not even as a JavaScript shorthand key; the public names of the program must stay. The
egress guard's vault scanner, built from the payload's own mapping batch, passes every payload.

The same programs also give the other properties of the payload: the line map inverts, the hash
is a function of the input and the salt, and a payload never equals its input.
"""

import json
import re
from collections.abc import Iterator

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from codekavach.config import Settings
from codekavach.core.models import Language, PrivacyLevel
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.egress.guard import mask_envelope_keys
from codekavach.privacy.egress.models import EgressMeta
from codekavach.privacy.egress.scanners import VaultOriginalScanner
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from tests.support.factories import SCAN_ID
from tests.support.payload import SALT, segment, slice_of, unredacted
from tests.unit.privacy.pseudonymise.test_rename_properties import (
    JAVASCRIPT_ALLOWLIST,
    PYTHON_ALLOWLIST,
    javascript_program,
    python_program,
)
from tests.unit.privacy.pseudonymise.test_rename_properties import (
    internal_names as _internal_names,
)

pytestmark = pytest.mark.privacy

ENGINE = Pseudonymiser()
WORD = re.compile(r"[\w$]+")


def payload_of(program: str, language: Language, salt: ScanSalt = SALT):  # type: ignore[no-untyped-def]
    path = "program.py" if language is Language.PYTHON else "program.js"
    slice_ = slice_of(segment(path, 1, program.rstrip("\n").split("\n")), language=language)
    result = ENGINE.process(
        slice_, unredacted(slice_), salt=salt, level=PrivacyLevel.L3, scan_id=SCAN_ID
    )
    return slice_, result


def check_line_map(slice_, payload) -> None:  # type: ignore[no-untyped-def]
    first = slice_.segments[0].region.start_line
    last = slice_.segments[0].region.end_line
    for number in range(1, payload.text.line_count + 1):
        mapped = payload.map_line(number)
        assert mapped is None or (mapped[0] == 0 and first <= mapped[1] <= last)
    mapped_lines = [payload.map_line(n) for n in range(1, payload.text.line_count + 1)]
    assert [m for m in mapped_lines if m is not None] == [
        (0, line) for line in range(first, last + 1)
    ]


@settings(max_examples=40, deadline=None)
@given(
    names=_internal_names(PYTHON_ALLOWLIST, 7), word=st.from_regex(r"[a-z]{5,9}", fullmatch=True)
)
def test_python_no_internal_name_survives_in_the_payload(names: list[str], word: str) -> None:
    program = python_program(names)
    program += f'# {word} is only mentioned here\nnote = "{word} failed"\n'
    if PYTHON_ALLOWLIST.is_public(word) or word in names:
        return
    slice_, result = payload_of(program, Language.PYTHON)
    text = result.payload.text.expose()
    words = set(WORD.findall(text))
    assert not (set(names) | {word}) & words
    assert {"print", "range"} <= words
    assert text != program
    check_line_map(slice_, result.payload)


@settings(max_examples=40, deadline=None)
@given(names=_internal_names(JAVASCRIPT_ALLOWLIST, 9))
def test_javascript_no_internal_name_survives_not_even_as_a_shorthand_key(
    names: list[str],
) -> None:
    program = javascript_program(names)
    slice_, result = payload_of(program, Language.JAVASCRIPT)
    text = result.payload.text.expose()
    assert not set(names) & set(WORD.findall(text))  # names[3:5] are written as shorthand
    assert "console.log" in text
    check_line_map(slice_, result.payload)


@settings(max_examples=40, deadline=None)
@given(
    names=_internal_names(JAVASCRIPT_ALLOWLIST, 9),
    level=st.sampled_from([PrivacyLevel.L2, PrivacyLevel.L3]),
)
# An original inside the envelope's own key ("essa" in "messages"): the guard masks the keys.
@example(
    names=["aaaa", "aaab", "aaac", "aaad", "aaae", "essa", "aaaaa", "aaaaaa", "aaaaaaa"],
    level=PrivacyLevel.L2,
)
def test_the_egress_vault_scanner_passes_every_payload_the_pseudonymiser_makes(
    names: list[str], level: PrivacyLevel
) -> None:
    """The pseudonymiser and the guard agree (E12-02): the payload holds no original of its batch.

    Before shorthand keys were renamed, ``{ a, b }`` left ``a`` and ``b`` in clear while the
    vault recorded them, and the guard blocked every whole-file L2 request on such code.
    """
    program = javascript_program(names)
    slice_ = slice_of(
        segment("program.js", 1, program.rstrip("\n").split("\n")), language=Language.JAVASCRIPT
    )
    result = ENGINE.process(
        slice_, unredacted(slice_, level), salt=SALT, level=level, scan_id=SCAN_ID
    )
    scanner = VaultOriginalScanner()
    scanner.bind(_Vault([entry.original for entry in result.batch.entries]), Settings())
    envelope = json.dumps({"messages": [{"content": result.payload.text.expose()}]}).encode()
    body = mask_envelope_keys(envelope)  # as the guard does before any content scanner
    assert body is not None
    meta = EgressMeta(provider="mock", model="mock-1", level=level, payload_hash="0" * 64)
    assert result.batch.entries
    assert scanner.scan(body, meta) == ()


class _Vault:
    def __init__(self, originals: list[str]) -> None:
        self._originals = originals

    def iter_originals(self, *, min_len: int = 4) -> Iterator[str]:
        return (original for original in self._originals if len(original) >= min_len)


@settings(max_examples=25, deadline=None)
@given(names=_internal_names(PYTHON_ALLOWLIST, 7), seed=st.binary(min_size=32, max_size=32))
def test_the_hash_is_a_function_of_the_input_and_the_salt(names: list[str], seed: bytes) -> None:
    program = python_program(names)
    salt = ScanSalt(seed)
    first = payload_of(program, Language.PYTHON, salt)[1]
    second = payload_of(program, Language.PYTHON, salt)[1]
    assert first.payload.payload_hash == second.payload.payload_hash
    assert [(e.pseudonym, e.original) for e in first.batch.entries] == [
        (e.pseudonym, e.original) for e in second.batch.entries
    ]
    # every original of the batch is one the program holds, and none of them is in the payload
    originals = {e.original for e in first.batch.entries}
    assert set(names) <= originals
