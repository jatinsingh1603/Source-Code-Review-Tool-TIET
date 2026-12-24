r"""The GitHub App: its manifest, its registration and the signature of its webhooks.

Owning epic: E34.

CodeKavach has no App of its own that clients install. Whoever runs a server registers one for
it, private to their organisation, so nobody else holds a key to their repositories
(``docs/deployment/github-app.md``)::

    python -m codekavach.integrations.github.app manifest --server https://review.example.com \
        --organisation example > register.html
    python -m codekavach.integrations.github.app exchange CODE --into /etc/codekavach

The first prints a page whose button sends the manifest to GitHub. GitHub answers with a code in the
address bar. The second exchanges the code, once and within an hour, for the App's id, private
key and webhook secret, writes the two secrets to files only their owner can read, and prints the
settings.
"""

import argparse
import hashlib
import hmac
import html
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from codekavach.integrations.github.transport import DEFAULT_API_URL, GitHubClient, GitHubError

WEBHOOK_PATH: Final = "/api/v1/webhooks/github"
# After registration the browser goes there with the code. Nothing listens: the code opens the
# private key, so it must not end in the log of a server.
REDIRECT_URL: Final = "http://127.0.0.1:9/codekavach-app-created"
READ: Final = {"contents": "read", "metadata": "read", "pull_requests": "read"}
WRITE: Final = {"checks": "write", "metadata": "read", "pull_requests": "write"}
PERMISSIONS: Final = {**READ, **WRITE}
EVENTS: Final = ("check_run", "check_suite", "pull_request", "push")
KEY_FILE: Final = "github-app.pem"
SECRET_FILE: Final = "github-webhook-secret"  # noqa: S105 - a file name
_CODE: Final = re.compile(r"[A-Za-z0-9_-]{10,128}")


def verify_webhook_signature(body: bytes, signature: str | None, secret: str) -> bool:
    """Whether ``signature`` (``X-Hub-Signature-256``) is the HMAC-SHA256 of ``body``.

    The comparison takes the same time wherever the two differ.
    """
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    given = (signature or "").encode("utf-8", "replace")
    return bool(secret) and hmac.compare_digest(expected.encode(), given)


def manifest(server: str, *, name: str = "CodeKavach review") -> dict[str, Any]:
    """The registration document of an App for the server at ``server``."""
    base = server.rstrip("/")
    if not base.startswith("https://"):
        raise ValueError("GitHub sends webhooks to an https address only")
    return {
        "name": name,
        "url": base,
        "hook_attributes": {"url": base + WEBHOOK_PATH, "active": True},
        "redirect_url": REDIRECT_URL,
        "public": False,
        "default_permissions": dict(PERMISSIONS),
        "default_events": list(EVENTS),
    }


def registration_page(
    document: dict[str, Any], *, organisation: str | None = None, host: str = "https://github.com"
) -> str:
    """A page whose button sends ``document`` to GitHub, for an organisation or the account."""
    if organisation is not None and not re.fullmatch(r"[A-Za-z0-9-]{1,39}", organisation):
        raise ValueError("the organisation is not a GitHub name")
    where = f"organizations/{organisation}/settings/apps/new" if organisation else (
        "settings/apps/new"
    )  # fmt: skip
    value = html.escape(json.dumps(document), quote=True)
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>Register the App</title>\n'
        f'<form action="{html.escape(host.rstrip("/"), quote=True)}/{where}" method="post">\n'
        f'<input type="hidden" name="manifest" value="{value}">\n'
        "<p>GitHub shows the App before it is made. Afterwards the browser cannot open the next "
        "page: copy the value of <code>code</code> from its address bar.</p>\n"
        '<button type="submit">Register the App on GitHub</button></form></html>\n'
    )


@dataclass(frozen=True)
class Registration:
    """What GitHub hands out for a registered App."""

    app_id: int
    slug: str
    private_key: str = field(repr=False)
    webhook_secret: str = field(repr=False)


def exchange_manifest_code(code: str, client: GitHubClient) -> Registration:
    """Exchange the code of the manifest flow, which works once and for an hour.

    Raises:
        GitHubError: GitHub refused the code or its answer lacks a part.
    """
    if _CODE.fullmatch(code) is None:
        raise GitHubError("this is not a code of the registration")
    answer: Any = client.request("POST", f"/app-manifests/{code}/conversions").json()
    parts = answer if isinstance(answer, dict) else {}
    found = [parts.get(name) for name in ("id", "slug", "pem", "webhook_secret")]
    number, slug, pem, secret = found
    if not (
        isinstance(number, int)
        and isinstance(slug, str)
        and isinstance(pem, str)
        and isinstance(secret, str)
        and secret
    ):
        raise GitHubError("GitHub's answer lacks the App's id, key or webhook secret")
    return Registration(number, slug, pem, secret)


def _write_private(path: Path, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def store(registration: Registration, into: Path) -> str:
    """Write the two secrets below ``into`` and return the settings that name them.

    Raises:
        FileExistsError: a file is there already; it is not replaced.
    """
    into.mkdir(mode=0o700, parents=True, exist_ok=True)
    key, secret = (into / KEY_FILE).resolve(), (into / SECRET_FILE).resolve()
    for path in (key, secret):
        if path.exists():
            raise FileExistsError(path)
    _write_private(key, registration.private_key)
    _write_private(secret, registration.webhook_secret)
    return (
        "[integrations.github]\n"
        "enabled = true\n"
        f"app_id = {registration.app_id}\n"
        f'app_private_key = "file:{key.as_posix()}"\n'
        f'webhook_secret = "file:{secret.as_posix()}"\n'
        "# installation_id = the number at the end of the address of the installation's settings\n"
    )


def main(
    argv: Sequence[str] | None = None,
    client_factory: Callable[[str], GitHubClient] = lambda url: GitHubClient(None, api_url=url),
) -> int:
    """Print the registration page, or exchange its code."""
    parser = argparse.ArgumentParser(prog="python -m codekavach.integrations.github.app")
    commands = parser.add_subparsers(dest="command", required=True)
    page = commands.add_parser("manifest", help="print the page that registers the App")
    page.add_argument("--server", required=True, help="public https address of your server")
    page.add_argument("--organisation", help="GitHub organisation that will own the App")
    page.add_argument("--name", default="CodeKavach review", help="name of the App")
    page.add_argument("--github", default="https://github.com", help="your GitHub server")
    code = commands.add_parser("exchange", help="exchange the code for the App's secrets")
    code.add_argument("code")
    code.add_argument("--into", type=Path, required=True, help="directory for the two secrets")
    code.add_argument("--api-url", default=DEFAULT_API_URL)
    chosen = parser.parse_args(argv)
    try:
        if chosen.command == "manifest":
            document = manifest(chosen.server, name=chosen.name)
            text = registration_page(document, organisation=chosen.organisation, host=chosen.github)
        else:
            with client_factory(chosen.api_url) as client:
                text = store(exchange_manifest_code(chosen.code, client), chosen.into)
    except FileExistsError as error:
        sys.stderr.write(f"{error.args[0]} exists already; move it away first\n")
        return 2
    except (GitHubError, ValueError, OSError) as error:
        sys.stderr.write(f"{error}\n")
        return 2
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
