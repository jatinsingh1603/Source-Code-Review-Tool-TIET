"""An L4 payload carries no client text: the planted candidates of the sample application (E27-01).

For every planted weakness of KavachBank, the fact bundle is extracted from the real file and
rendered. Every token of the rendered text must be a vocabulary member, a number, a fixed key or a
public API name the allowlist vouches for, and no identifier, literal word or comment word of four
letters or more from the client file may appear unless it is one of those public words.
"""

import re
from pathlib import Path

import pytest

from codekavach.core.models import Language, Location
from codekavach.parsing import parse
from codekavach.privacy.ir.extract import FactExtractor
from codekavach.privacy.ir.render import in_grammar, render_facts
from codekavach.privacy.ir.schema import is_public_api
from codekavach.privacy.ir.vocab import (
    API_FAMILIES,
    NUMERIC_ATTRIBUTES,
    FrameworkContext,
    GuardKind,
    PositionFact,
    SanitiserKind,
    SinkKind,
    SkeletonClass,
    SourceKind,
    TypeFact,
)
from codekavach.privacy.pseudonymise.allowlist import NoAllowlistError, PublicAllowlist
from tests.support.factories import make_candidate
from tests.support.kavachbank import FIXTURE_ROOT, load_manifest

pytestmark = pytest.mark.privacy

LANGUAGES = {".py": Language.PYTHON, ".js": Language.JAVASCRIPT}
VOCABULARY = {
    member.value
    for enum in (
        SourceKind,
        SinkKind,
        SanitiserKind,
        GuardKind,
        TypeFact,
        FrameworkContext,
        SkeletonClass,
        PositionFact,
    )
    for member in enum
}
FIXED = {
    "codekavach", "abstract", "facts", "candidate", "language", "truncated", "yes", "api",
    "position", "clamped", "source", "sink", "sanitiser", "path", "guard", "control", "type",
    "framework", "literal_shape", "python", "javascript", *NUMERIC_ATTRIBUTES,
}  # fmt: skip
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")


def allowlist_for(language: Language) -> PublicAllowlist | None:
    try:
        return PublicAllowlist.bundled(language)
    except NoAllowlistError:
        return None


def planted() -> list[tuple[str, int, int]]:
    return [(v.file, v.line, v.cwe) for v in load_manifest().planted_vulnerabilities]


@pytest.mark.parametrize(("file", "line", "cwe"), planted(), ids=str)
def test_the_rendered_facts_carry_no_client_word(file: str, line: int, cwe: int) -> None:
    language = LANGUAGES[Path(file).suffix]
    text = (FIXTURE_ROOT / file).read_text(encoding="utf-8")
    parsed = parse(file, language, text)
    candidate = make_candidate(
        cwe=(cwe,),
        locations=(Location(path=file, start_line=line, end_line=line),),
        language=language,
        taint_path=None,
    )
    allowlist = allowlist_for(language)
    bundle = FactExtractor(allowlist_for=allowlist_for).extract(
        candidate, parsed=parsed, symbols=None, taint_path=None
    )
    rendered = render_facts(bundle)
    assert all(in_grammar(row) for row in rendered.splitlines())

    apis = {fact.api for fact in bundle.facts if fact.api is not None}
    for api in apis:
        assert api in API_FAMILIES or is_public_api(api, allowlist), api
    public_words = VOCABULARY | FIXED | {part for api in apis for part in api.split(".")}

    client_words = {
        word
        for word in WORD.findall(text)
        if word not in public_words and not (allowlist and allowlist.is_public(word))
    }
    tokens = set(re.split(r"[\s=,:]+", rendered))
    leaked = sorted(tokens & client_words)
    assert leaked == [], leaked
    for word in client_words:
        assert not re.search(rf"\b{re.escape(word)}\b", rendered), word
