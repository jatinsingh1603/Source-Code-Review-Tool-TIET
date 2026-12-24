"""``secret.composed``: secrets split across literals or wrapped in base64 or hex (#356)."""

import base64

import pytest

from codekavach.config.models.root import Settings
from codekavach.core.models import Language, RawCode
from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.detect.secrets import composed
from codekavach.privacy.detect.secrets.builtin import register_secret_detectors
from codekavach.privacy.detect.secrets.composed import ComposedSecretDetector
from tests.support.perf import assert_within_budget, measure
from tests.support.synthetic import synthetic_value

GITHUB = synthetic_value("secret", "github_token")
AWS_SECRET = synthetic_value("secret", "aws_secret_key")
JWT = synthetic_value("secret", "jwt")


def halves(value: str) -> tuple[str, str]:
    return value[: len(value) // 2], value[len(value) // 2 :]


def found(text: str, language: Language = Language.PYTHON) -> list[tuple[str, str]]:
    """``(subtype, covered text)`` for each span of the detector, in text order."""
    raw = text.encode("utf-8")
    spans = ComposedSecretDetector().detect(RawCode(text), path="src/app.py", language=language)
    ordered = sorted(spans, key=lambda s: (s.start_byte, s.end_byte, s.subtype))
    return [(s.subtype, raw[s.start_byte : s.end_byte].decode("utf-8")) for s in ordered]


def covered(text: str, language: Language = Language.PYTHON) -> list[str]:
    """The texts the whole secret registry would replace, after overlap resolution."""
    raw = text.encode("utf-8")
    spans = detect_all(
        RawCode(text),
        path="src/app.py",
        language=language,
        settings=Settings(),
        registry=register_secret_detectors(DetectorRegistry()),
    )
    return [raw[s.start_byte : s.end_byte].decode("utf-8") for s in spans]


FIRST, SECOND = halves(GITHUB)


@pytest.mark.parametrize(
    ("text", "language"),
    [
        (f'TOKEN = "{FIRST}" + "{SECOND}"\n', Language.PYTHON),
        (f'TOKEN = ("{FIRST}"\n         "{SECOND}")\n', Language.PYTHON),
        (f"TOKEN = '{FIRST}' \\\n    '{SECOND}'\n", Language.PYTHON),
        (f'const token = "{FIRST}" +\n  "{SECOND}";\n', Language.JAVASCRIPT),
        (f"const token = `{FIRST}` + `{SECOND}`;\n", Language.JAVASCRIPT),
        (f'$token = "{FIRST}" . "{SECOND}";\n', Language.PHP),
        (f'String token = "{FIRST}" + "{SECOND}";\n', Language.JAVA),
    ],
    ids=["py-plus", "py-implicit", "py-continuation", "js-plus", "js-template", "php-dot", "java"],
)
def test_a_token_split_across_literals_is_found_over_the_whole_expression(
    text: str, language: Language
) -> None:
    hits = found(text, language)
    assert ("github_token", text[text.index(FIRST) : text.index(SECOND) + len(SECOND)]) in hits


def test_the_whole_expression_becomes_one_placeholder_inside_balanced_quotes() -> None:
    text = f'TOKEN = "{FIRST}" + "{SECOND}"\nOTHER = 1\n'
    assert covered(text) == [f'{FIRST}" + "{SECOND}']


def test_the_name_before_a_joined_value_still_counts() -> None:
    first, second = halves(AWS_SECRET)
    text = f'const secretKey = "{first}" + "{second}";\n'
    assert covered(text, Language.JAVASCRIPT) == [f'{first}" + "{second}']


def test_a_prefix_piece_is_redacted_with_the_token_it_joins() -> None:
    text = f'HEADER = "Bearer " + "{FIRST}" + "{SECOND}"\n'
    assert covered(text) == [f'Bearer " + "{FIRST}" + "{SECOND}']


@pytest.mark.parametrize(
    ("encoded", "subtype"),
    [
        (base64.b64encode(GITHUB.encode()).decode(), "github_token"),
        (base64.urlsafe_b64encode(GITHUB.encode()).decode().rstrip("="), "github_token"),
        (GITHUB.encode().hex(), "github_token"),
        (base64.b64encode(JWT.encode()).decode(), "jwt"),
        # pragma: allowlist nextline secret
        (base64.b64encode(b'db_password = "Qm7rT2vX9pL4sK8w"').decode(), "generic_credential"),
    ],
    ids=["base64", "base64url-unpadded", "hex", "jwt-shape", "assignment"],
)
def test_an_encoded_secret_is_found_over_the_whole_literal(encoded: str, subtype: str) -> None:
    assert (subtype, encoded) in found(f'BLOB = "{encoded}"\n')


def test_a_split_encoded_secret_is_found_over_the_joined_literals() -> None:
    first, second = halves(base64.b64encode(GITHUB.encode()).decode())
    text = f'BLOB = "{first}" + "{second}"\n'
    assert covered(text) == [f'{first}" + "{second}']


@pytest.mark.parametrize(
    "text",
    [
        'greeting = "Hello, " + name + "!"\n',
        'path = "src/" + "app/" + "main.py"\n',
        'SQL = ("SELECT id, name "\n       "FROM accounts "\n       "WHERE id = ?")\n',
        f'msg = "{base64.b64encode(b"Hello there, world").decode()}"\n',
        f'digest = "{"0" * 64}"\n',
        "const t = `${a}` + `${b}`;\n",
        "x = 1 + 2\n",
    ],
    ids=["names", "path", "sql", "base64-prose", "hex-zeros", "templates", "no-literals"],
)
def test_ordinary_literals_are_left_alone(text: str) -> None:
    assert found(text) == []


def test_a_template_with_a_substitution_is_not_joined() -> None:
    text = f"const token = `{FIRST}${{x}}` + `{SECOND}`;\n"
    assert all(subtype != "github_token" for subtype, _ in found(text, Language.JAVASCRIPT))


def test_offsets_are_bytes_when_the_text_is_not_ascii() -> None:
    text = f'# café ünïcode\nTOKEN = "{FIRST}" + "{SECOND}"\n'
    assert ("github_token", f'{FIRST}" + "{SECOND}') in found(text)


@pytest.mark.parametrize(
    "text",
    [
        '"a" + ' * 20_000 + '"b"\n',
        '"' + "\\" * 50_000 + "\n",
        "`" + "\\x" * 30_000,
        '"' + "A" * 60_000 + '"\n',
        ("'q' '" * 15_000) + "\n",
    ],
    ids=["long-run", "backslashes", "open-template", "long-literal", "alternating-quotes"],
)
def test_a_crafted_text_takes_linear_time(text: str) -> None:
    detector = ComposedSecretDetector()

    def run() -> None:
        detector.detect(RawCode(text), path="src/app.py", language=Language.PYTHON)

    assert_within_budget(measure(run, repeat=1), 2.0, label="secret.composed")


def _wrapped(value: str, levels: int) -> str:
    for _ in range(levels):
        value = base64.b64encode(value.encode()).decode()
    return value


@pytest.mark.parametrize("levels", [1, 2, 3])
def test_an_encoding_inside_an_encoding_is_decoded(levels: int) -> None:
    text = f'data: "{_wrapped(GITHUB, levels)}"\n'
    assert found(text) == [("github_token", _wrapped(GITHUB, levels))]


def test_decoding_stops_at_the_depth_limit_and_at_the_size_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []
    real = composed._decoded

    def counted(value: str) -> str | None:
        calls.append(len(value))
        return real(value)

    monkeypatch.setattr(composed, "_decoded", counted)
    detector = ComposedSecretDetector()
    detector.detect(
        RawCode(f'x = "{_wrapped("plain words only", 6)}"'), path="a", language=Language.PYTHON
    )
    assert len(calls) == composed.MAX_DECODE_DEPTH
    calls.clear()
    detector.detect(RawCode('x = "' + "QUJD" * 5000 + '"'), path="a", language=Language.PYTHON)
    assert calls == []
