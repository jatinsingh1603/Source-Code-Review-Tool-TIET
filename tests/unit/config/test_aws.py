"""AWS keys for Bedrock: a named profile, or the environment, and never a mix of the two."""

from pathlib import Path

import pytest

from codekavach.config.aws import aws_credentials
from codekavach.config.models.llm import LLMSettings, ProviderSettings, key_available
from codekavach.llm.providers.base import ProviderError
from codekavach.llm.providers.bedrock import BedrockProvider
from codekavach.llm.tasks.triage import TriageTask
from tests.support.factories import make_payload

ENV_KEY = "AKIAIOSFODNN7EXAMPLE"  # pragma: allowlist secret
FILE_KEY = "AKIAI44QH8DHBEXAMPLE"  # pragma: allowlist secret
CONFIG_KEY = "AKIAIOSFODNN8EXAMPLE"  # pragma: allowlist secret


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    folder = tmp_path / ".aws"
    folder.mkdir()
    (folder / "credentials").write_text(
        f"[default]\naws_access_key_id = {FILE_KEY}\naws_secret_access_key = file-default\n"
        f"[review]\naws_access_key_id = {FILE_KEY}\naws_secret_access_key = file-review%x\n"
        "aws_session_token = tok\n[sso]\nsso_start_url = https://example.org\n",
        encoding="utf-8",
    )
    (folder / "config").write_text(
        f"[profile onlyconfig]\naws_access_key_id = {CONFIG_KEY}\n"
        "aws_secret_access_key = config-secret\nregion = eu-west-1\n",
        encoding="utf-8",
    )
    return {
        "HOME": str(tmp_path),
        "AWS_ACCESS_KEY_ID": ENV_KEY,
        "AWS_SECRET_ACCESS_KEY": "from-the-environment",  # pragma: allowlist secret
    }


def _read(profile: str | None, env: dict[str, str]) -> tuple[str, str, str | None] | None:
    found = aws_credentials(profile, env)
    if found is None:
        return None
    access, secret, token = found
    return (
        access.get_secret_value(),
        secret.get_secret_value(),
        token.get_secret_value() if token else None,
    )


def test_without_a_profile_the_variables_are_used(env: dict[str, str]) -> None:
    assert _read(None, env) == (ENV_KEY, "from-the-environment", None)
    assert _read(None, {"HOME": env["HOME"]}) is None  # the default profile is not guessed


def test_a_profile_is_read_from_the_credentials_and_then_the_config_file(
    env: dict[str, str],
) -> None:
    assert _read("review", env) == (FILE_KEY, "file-review%x", "tok")
    assert _read("onlyconfig", env) == (CONFIG_KEY, "config-secret", None)
    assert _read("default", env) == (FILE_KEY, "file-default", None)


@pytest.mark.parametrize("profile", ["missing", "sso"])
def test_a_profile_without_keys_never_falls_back_to_the_variables(
    profile: str, env: dict[str, str]
) -> None:
    assert _read(profile, env) is None


def test_the_file_variables_move_the_files(env: dict[str, str], tmp_path: Path) -> None:
    other = tmp_path / "elsewhere"
    other.write_text(
        f"[review]\naws_access_key_id = {CONFIG_KEY}\naws_secret_access_key = moved\n",
        encoding="utf-8",
    )
    env["AWS_SHARED_CREDENTIALS_FILE"] = str(other)
    assert _read("review", env) == (CONFIG_KEY, "moved", None)


def test_a_damaged_file_is_not_available_and_not_quoted(env: dict[str, str]) -> None:
    (Path(env["HOME"]) / ".aws" / "credentials").write_text("not an ini file", encoding="utf-8")
    assert _read("review", env) is None


def _bedrock(profile: str | None) -> ProviderSettings:
    return ProviderSettings.model_validate(
        {"kind": "bedrock", "model": "m", "region": "eu-west-1", "aws_profile": profile}
    )


def test_the_profile_signs_the_request(env: dict[str, str]) -> None:
    signed = BedrockProvider("p", _bedrock("review"), env=env).prepare(TriageTask(), make_payload())
    assert f"Credential={FILE_KEY}/" in signed.headers["authorization"]
    assert signed.headers["x-amz-security-token"] == "tok"
    own = BedrockProvider("p", _bedrock(None), env=env).prepare(TriageTask(), make_payload())
    assert f"Credential={ENV_KEY}/" in own.headers["authorization"]
    with pytest.raises(ProviderError, match="aws_credentials_not_available"):
        BedrockProvider("p", _bedrock("sso"), env=env)


def test_a_provider_without_usable_keys_is_not_configured(
    env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert key_available(_bedrock("review")) and key_available(_bedrock(None))
    assert not key_available(_bedrock("sso"))
    llm = LLMSettings.model_validate({"providers": {"p": _bedrock("sso").model_dump()}})
    assert llm.selected_provider()[0] == "mock"


@pytest.mark.privacy
def test_a_profile_that_was_given_another_identity_does_not_share_its_answers(
    env: dict[str, str], tmp_path: Path
) -> None:
    """The name of a profile stays when the shared files give it another key, account or role."""

    def account(**fields: object) -> str:
        settings = ProviderSettings.model_validate(
            {"kind": "bedrock", "region": "eu-west-1", "model": "m", **fields}
        )
        return BedrockProvider("b", settings, env=env).account()

    files = tmp_path / ".aws"
    before = account(aws_profile="review")
    assert before == account(aws_profile="default") != account()  # one key, whatever its name
    credentials = files / "credentials"
    credentials.write_text(credentials.read_text().replace(FILE_KEY, CONFIG_KEY), encoding="utf-8")
    assert account(aws_profile="review") != before

    profile = "[profile corp]\nsso_start_url = https://example.org\nsso_region = eu-west-1\n"
    seen = set()
    for number, role in (("1" * 12, "Reviewer"), ("2" * 12, "Reviewer"), ("2" * 12, "Admin")):
        (files / "config").write_text(
            f"{profile}sso_account_id = {number}\nsso_role_name = {role}\n", encoding="utf-8"
        )
        seen.add(account(aws_profile="corp", identity={"method": "sso"}))
    assert len(seen) == 3
