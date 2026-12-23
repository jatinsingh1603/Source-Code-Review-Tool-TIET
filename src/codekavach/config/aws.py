"""AWS access keys from the environment or from a named profile of the shared AWS files.

Owning epic: E22 (used by the Bedrock adapter).

``llm.providers.<id>.aws_profile`` names a profile. Its ``aws_access_key_id``,
``aws_secret_access_key`` and optional ``aws_session_token`` are read from the credentials file
(``AWS_SHARED_CREDENTIALS_FILE``, else ``~/.aws/credentials``) and then from the config file
(``AWS_CONFIG_FILE``, else ``~/.aws/config``), as the AWS tools do. Without a profile the
``AWS_*`` variables are used.

A named profile never falls back to the variables: signing with another identity than the one the
operator named would bill, and send code to, the wrong account. A profile that holds no access
keys of its own (single sign-on, an assumed role, a credential process) counts as not available.
The reader lives in the configuration package because the LLM layer may not read files (I2). No
error and no log line repeats anything from the files.
"""

import configparser
from collections.abc import Iterator, Mapping
from pathlib import Path

from pydantic import SecretStr

AwsCredentials = tuple[SecretStr, SecretStr, SecretStr | None]
_MAX_FILE_BYTES = 1_048_576


def _files(profile: str, env: Mapping[str, str]) -> Iterator[tuple[Path, str]]:
    home = Path(env.get("HOME") or env.get("USERPROFILE") or "~").expanduser() / ".aws"
    credentials = env.get("AWS_SHARED_CREDENTIALS_FILE")
    config = env.get("AWS_CONFIG_FILE")
    yield Path(credentials).expanduser() if credentials else home / "credentials", profile
    section = profile if profile == "default" else f"profile {profile}"
    yield Path(config).expanduser() if config else home / "config", section


def _section(path: Path, name: str) -> Mapping[str, str]:
    parser = configparser.RawConfigParser(strict=False, default_section="")
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return {}
        parser.read_string(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, configparser.Error):
        return {}
    return dict(parser[name]) if parser.has_section(name) else {}


def _keys(source: Mapping[str, str]) -> AwsCredentials | None:
    access = source.get("aws_access_key_id", "").strip()
    secret = source.get("aws_secret_access_key", "").strip()
    token = source.get("aws_session_token", "").strip()
    if not access or not secret:
        return None
    return SecretStr(access), SecretStr(secret), SecretStr(token) if token else None


def aws_credentials(profile: str | None, env: Mapping[str, str]) -> AwsCredentials | None:
    """``(access key id, secret access key, session token)``, or ``None`` when not available."""
    if profile is None:
        names = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
        return _keys({name.lower(): env.get(name, "") for name in names})
    for path, section in _files(profile, env):
        found = _keys(_section(path, section))
        if found is not None:
            return found
    return None
