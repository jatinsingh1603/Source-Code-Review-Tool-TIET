"""``.github/codekavach.yml``: what a repository may choose for the App's scans.

Owning epic: E34.

The file is untrusted. It is read from the default branch, so a pull request cannot change it for
itself, but whoever can write there does not run this server. It can therefore set four keys, none
of which starts a program, names a provider or decides what is sent::

    include: ["src/**"]
    exclude: ["src/generated/**"]
    profile: bank - strict
    fail_on: high

Every other key is refused and logged by its name, and the rest of the file still counts. A file
that is too large, nested or not YAML is refused whole.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

import yaml

from codekavach.config.profiles import BUILTIN_PROFILES
from codekavach.core.log import get_logger
from codekavach.integrations.github.transport import GitHubClient, GitHubError

_LOG = get_logger(__name__)
PATH: Final = ".github/codekavach.yml"
MAX_BYTES: Final = 16 * 1024
MAX_DEPTH: Final = 4
MAX_EVENTS: Final = 1000
MAX_GLOBS: Final = 100
MAX_GLOB: Final = 200
SEVERITIES: Final = ("critical", "high", "medium", "low", "info", "none")
_KEY: Final = re.compile(r"[A-Za-z0-9_.-]{1,40}")


@dataclass(frozen=True)
class RepoConfig:
    """What the file sets, and the names of what was refused."""

    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    profile: str | None = None
    fail_on: str | None = None
    refused: tuple[str, ...] = field(default=())

    def as_settings(self) -> dict[str, Any]:
        """The choices as settings of an untrusted project; ``exclude`` adds to the excludes."""
        scan: dict[str, Any] = {}
        if self.include:
            scan["include"] = list(self.include)
        if self.fail_on:
            scan["fail_on"] = self.fail_on
        return {
            **({"scan": scan} if scan else {}),
            **({"ingest": {"excludes": list(self.exclude)}} if self.exclude else {}),
            **({"profile": self.profile} if self.profile else {}),
        }


def _globs(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not 0 < len(value) <= MAX_GLOBS:
        raise ValueError("not a list of patterns")
    for item in value:
        if (
            not isinstance(item, str)
            or not 0 < len(item) <= MAX_GLOB
            or not item.isprintable()
            or item.startswith(("/", "~", "!"))
            or "\\" in item
            or ".." in item.split("/")
        ):
            raise ValueError("not a pattern inside the repository")
    return tuple(value)


def _one_of(allowed: tuple[str, ...]) -> Callable[[Any], str]:
    def check(value: Any) -> str:
        if not isinstance(value, str) or value not in allowed:
            raise ValueError("not an allowed value")
        return value

    return check


KEYS: Final[Mapping[str, Callable[[Any], Any]]] = {
    "include": _globs,
    "exclude": _globs,
    "profile": _one_of(BUILTIN_PROFILES),
    "fail_on": _one_of(SEVERITIES),
}


def _load(text: str) -> Any:
    """The document, read with the safe loader once its shape is known to be small."""
    depth = 0
    for count, event in enumerate(yaml.parse(text, Loader=yaml.SafeLoader)):
        if isinstance(event, yaml.CollectionStartEvent):
            depth += 1
        elif isinstance(event, yaml.CollectionEndEvent):
            depth -= 1
        if depth > MAX_DEPTH or count > MAX_EVENTS or isinstance(event, yaml.AliasEvent):
            raise ValueError("too deep, too long or with an alias")
    return yaml.safe_load(text)


def parse(data: bytes) -> RepoConfig:
    """What ``data`` sets; never raises for what a repository can write."""
    try:
        if len(data) > MAX_BYTES:
            raise ValueError("too large")
        document = _load(data.decode("utf-8"))
        if document is None:
            return RepoConfig()
        if not isinstance(document, dict):
            raise ValueError("not a mapping")
    except (ValueError, yaml.YAMLError, RecursionError):
        _LOG.warning("github.repo_config_refused", extra={"key": "(the whole file)"})
        return RepoConfig(refused=("(the whole file)",))
    chosen: dict[str, Any] = {}
    refused: list[str] = []
    for key, value in document.items():
        check = KEYS.get(key) if isinstance(key, str) else None
        try:
            if check is None:
                raise ValueError("not a key of this file")
            chosen[key] = check(value)
        except ValueError:
            # The name is the repository's text: only a plain one is repeated.
            name = key if isinstance(key, str) and _KEY.fullmatch(key) else "(unreadable name)"
            refused.append(name)
            _LOG.warning("github.repo_config_refused", extra={"key": name})
    return RepoConfig(**chosen, refused=tuple(refused))


def fetch(client: GitHubClient, repo: str) -> RepoConfig:
    """The file on the default branch of ``repo``; an empty one when there is none."""
    try:
        response = client.request(
            "GET",
            f"/repos/{repo}/contents/{PATH}",
            headers={"Accept": "application/vnd.github.raw+json"},
            ok=(404,),
        )
    except GitHubError as error:
        if error.code == "gh_rate_limited" or error.status not in (400, 403):
            raise
        return RepoConfig(refused=("(the whole file)",))  # larger than GitHub hands out
    return RepoConfig() if response.status_code == 404 else parse(response.content)
