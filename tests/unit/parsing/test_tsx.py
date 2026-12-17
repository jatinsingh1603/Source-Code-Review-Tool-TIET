"""A ``.tsx`` file is parsed with the JSX dialect of the TypeScript grammar; a ``.ts`` is not."""

from codekavach.core.models import Language
from codekavach.parsing import parse
from codekavach.parsing.loader import is_jsx_dialect, load_language
from tests.unit.privacy.pseudonymise.test_payload_leaks import payload_of

TS = Language.TYPESCRIPT

COMPONENT = """\
export function LoungeBanner({ guestName }: { guestName: string }) {
  const greeting: string = formatGreeting(guestName);
  return <div className="banner"><MemberCard member={guestName} />Welcome aboard {greeting}</div>;
}
"""

# An angle-bracket type assertion: valid in a .ts file, ruled out by JSX in a .tsx file.
ASSERTION = "const total = <number>someValue;\n"


def test_only_typescript_tsx_files_use_the_jsx_dialect() -> None:
    assert is_jsx_dialect(TS, "src/App.tsx")
    assert is_jsx_dialect(TS, "src/App.TSX")
    assert not is_jsx_dialect(TS, "src/app.ts")
    assert not is_jsx_dialect(Language.JAVASCRIPT, "src/App.tsx")
    assert load_language(TS, jsx=True) is not load_language(TS)
    assert load_language(Language.PYTHON, jsx=True) is load_language(Language.PYTHON)


def test_a_tsx_component_parses_without_errors() -> None:
    parsed = parse("src/App.tsx", TS, COMPONENT)
    assert parsed.jsx
    assert parsed.error_count == 0
    assert any("Welcome aboard" in span.raw_text for span in parsed.string_literals())


def test_a_ts_file_keeps_the_plain_grammar() -> None:
    parsed = parse("src/total.ts", TS, ASSERTION)
    assert not parsed.jsx
    assert parsed.error_count == 0


def test_the_caller_can_name_the_dialect() -> None:
    assert parse("payload", TS, COMPONENT, jsx=True).error_count == 0
    assert parse("payload", TS, COMPONENT).error_count > 0


def test_a_tsx_slice_is_pseudonymised() -> None:
    payload = payload_of(COMPONENT, TS, "src/App.tsx")
    for original in ("LoungeBanner", "guestName", "formatGreeting", "MemberCard", "Welcome"):
        assert original not in payload
