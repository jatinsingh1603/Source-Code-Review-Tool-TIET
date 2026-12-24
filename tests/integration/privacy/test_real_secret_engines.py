"""The adapters against the installed Gitleaks and detect-secrets, on planted synthetic values.

Skipped where a tool is not installed, and a failure instead of a skip when
``CODEKAVACH_REQUIRE_SECRET_ENGINES`` is set (the ``secret-engines`` job of ``nightly.yml``, which
installs the versions of ``tools/secret_engines``). The values are made at run time and are no
real credentials: random letters and digits behind the prefix of a vendor.
"""

import os
import random
import string
from pathlib import Path

import pytest

from codekavach.core.models import Confidence
from codekavach.privacy.detect.secrets.adapters import (
    DetectSecretsEngine,
    EngineScan,
    ExternalSecretEngine,
    GitleaksEngine,
)

LETTERS = string.ascii_letters + string.digits


def made_up(prefix: str, length: int) -> str:
    return prefix + "".join(random.Random(prefix).choices(LETTERS, k=length))  # noqa: S311


# file -> (line of source, the value in it); the names are the ones a repository would have
SLACK_BOT = "xoxb" + "-1234567890-1234567890-" + made_up("", 24)
PLANTED = {
    "src/payments.py": ('stripe_key = "{}"', made_up("sk_" + "live_", 24), "stripe_secret_key"),
    "src/scm.js": ('const token = "{}";', made_up("ghp" + "_", 36), "github_token"),
    "deploy/ci.yml": ("  token: {}", made_up("glpat" + "-", 20), "gitlab_token"),
    "src/notify.py": ('SLACK = "{}"', SLACK_BOT, "slack_token"),
    "src/login.py": ('PASSWORD = "{}"  # pragma: allowlist secret', "", "generic_credential"),
}


@pytest.fixture
def tree(tmp_path: Path) -> dict[str, str]:
    """The planted files; the values by path."""
    values: dict[str, str] = {}
    for name, (line, value, _) in PLANTED.items():
        values[name] = value or made_up("Pw", 14)
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"\n{line.format(values[name])}\n", encoding="utf-8")
    (tmp_path / "src/clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    # What a hostile repository would add to blind the engines.
    (tmp_path / ".gitleaks.toml").write_text('[allowlist]\npaths = [".*"]\n', encoding="utf-8")
    (tmp_path / ".secrets.baseline").write_text("{}", encoding="utf-8")
    return values


def scan(engine: ExternalSecretEngine, root: Path, values: dict[str, str]) -> EngineScan:
    if not engine.available():
        if os.environ.get("CODEKAVACH_REQUIRE_SECRET_ENGINES"):
            pytest.fail(f"{engine.id} is not installed")
        pytest.skip(f"{engine.id} is not installed")
    names = [*values, "src/clean.py", ".gitleaks.toml", ".secrets.baseline"]
    result = engine.scan(names, workdir=root)
    assert result.skipped_files == 2, "the configuration files are not handed to the engine"
    assert set(result.spans) <= set(values)
    return result


def found(result: EngineScan, root: Path) -> dict[str, set[tuple[str, str]]]:
    """``(subtype, text)`` of every span at better than line precision, by file."""
    return {
        name: {
            (span.subtype, (root / name).read_bytes()[span.start_byte : span.end_byte].decode())
            for span in spans
            if span.confidence is Confidence.MEDIUM
        }
        for name, spans in result.spans.items()
    }


def test_gitleaks_finds_the_planted_values_and_every_rule_is_mapped(
    tmp_path: Path, tree: dict[str, str]
) -> None:
    result = scan(GitleaksEngine(), tmp_path, tree)
    seen = found(result, tmp_path)
    for name in ("src/payments.py", "src/scm.js", "deploy/ci.yml", "src/notify.py"):
        assert (PLANTED[name][2], tree[name]) in seen[name], name
    assert result.unmapped == 0
    assert {value.text for value in result.values} >= {tree["src/scm.js"], tree["deploy/ci.yml"]}


def test_detect_secrets_finds_the_planted_values_and_every_type_is_mapped(
    tmp_path: Path, tree: dict[str, str]
) -> None:
    result = scan(DetectSecretsEngine(), tmp_path, tree)
    seen = found(result, tmp_path)
    for name in ("src/payments.py", "src/notify.py", "src/login.py"):
        assert (PLANTED[name][2], tree[name]) in seen[name], name
    # For these two kinds the report hashes a part of the token: what is on the line is taken.
    values = {value.text for value in result.values}
    assert {span.subtype for span in result.spans["src/scm.js"]} >= {"github_token"}
    assert {span.subtype for span in result.spans["deploy/ci.yml"]} >= {"gitlab_token"}
    assert tree["src/scm.js"] in values
    assert any(tree["deploy/ci.yml"] in value for value in values)
    assert result.unmapped == 0
