"""AWS access keys from the environment or from a named profile of the shared AWS files.

Owning epic: E22 (used by the Bedrock adapter).

``llm.providers.<id>.aws_profile`` names a profile. Its ``aws_access_key_id``,
``aws_secret_access_key`` and optional ``aws_session_token`` are read from the credentials file
(``AWS_SHARED_CREDENTIALS_FILE``, else ``~/.aws/credentials``) and then from the config file
(``AWS_CONFIG_FILE``, else ``~/.aws/config``), as the AWS tools do. Without a profile the
``AWS_*`` variables are used.

A named profile never falls back to the variables: signing with another identity than the one the
operator named would bill, and send code to, the wrong account. A profile that holds no access
keys of its own (single sign-on, an assumed role, a credential process) counts as not available
here; the ``identity`` table of the provider signs in with it. ``sso_login`` reads what
``aws sso login`` left behind for that.
The reader lives in the configuration package because the LLM layer may not read files (I2). No
error and no log line repeats anything from the files.
"""

import configparser
import hashlib
import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Final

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


@dataclass(frozen=True, slots=True, repr=False)
class SsoLogin:
    """A login of ``aws sso login`` and the role that a profile takes with it."""

    region: str
    account_id: str
    role_name: str
    token: SecretStr

    def __repr__(self) -> str:
        return "SsoLogin(<redacted>)"


_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d{1,2}$")


def valid_region(region: str) -> bool:
    """Whether ``region`` has the form of an AWS region, so that it can stand in a host name."""
    return _REGION.fullmatch(region) is not None


# The areas of Bedrock's cross-region inference profiles, by the prefix of the model id.
_AREAS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "global": "the world",
        "us": "the United States",
        "us-gov": "AWS GovCloud (US)",
        "eu": "Europe",
        "apac": "Asia and the Pacific",
        "jp": "Japan",
        "au": "Australia",
        "ca": "Canada",
        "in": "India",
    }
)


def cross_region(model: str | None) -> str | None:
    """The area in which Bedrock may run ``model``, or ``None`` when it stays in the region.

    An inference profile is named by a prefix (``eu.anthropic...``) or by its ARN.
    """
    if model is None:
        return None
    name = model
    if model.startswith("arn:"):
        kind, _, name = model.rpartition(":")[2].partition("/")
        if kind == "application-inference-profile":
            return "the area its source profile covers"
        if kind != "inference-profile":
            return None
    return _AREAS.get(name.partition(".")[0])


def _expiry(text: object) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(text).replace("UTC", "Z"))
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class _SsoProfile:
    """What a profile of the AWS config file says about single sign-on; no secret."""

    session: str
    start: str
    region: str
    account_id: str
    role_name: str


def _sso_profile(profile: str, env: Mapping[str, str]) -> _SsoProfile | None:
    path, name = list(_files(profile, env))[1]
    section = _section(path, name)
    session = section.get("sso_session", "").strip()
    source = _section(path, f"sso-session {session}") if session else section
    found = _SsoProfile(
        session,
        source.get("sso_start_url", "").strip(),
        source.get("sso_region", "").strip(),
        section.get("sso_account_id", "").strip(),
        section.get("sso_role_name", "").strip(),
    )
    whole = found.start and found.account_id and found.role_name and valid_region(found.region)
    return found if whole else None


def sso_role(profile: str, env: Mapping[str, str]) -> tuple[str, str, str] | None:
    """``(start address, account, role)`` that ``profile`` signs in as, or ``None``."""
    found = _sso_profile(profile, env)
    return None if found is None else (found.start, found.account_id, found.role_name)


def sso_login(profile: str, env: Mapping[str, str], *, now: datetime) -> SsoLogin | None:
    """The login that ``profile`` uses, or ``None``: not configured for it, or it has run out."""
    chosen = _sso_profile(profile, env)
    if chosen is None:
        return None
    start = chosen.start
    name = hashlib.sha1((chosen.session or start).encode(), usedforsecurity=False).hexdigest()
    home = Path(env.get("HOME") or env.get("USERPROFILE") or "~").expanduser()
    path = home / ".aws" / "sso" / "cache" / f"{name}.json"
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        found = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(found, dict) or not isinstance(found.get("accessToken"), str):
        return None
    until = _expiry(found.get("expiresAt"))
    if until is None or until <= now or found.get("startUrl", start) != start:
        return None
    return SsoLogin(
        chosen.region, chosen.account_id, chosen.role_name, SecretStr(found["accessToken"])
    )
