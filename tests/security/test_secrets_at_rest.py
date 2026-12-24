"""Where a secret of the server may be found after it was used (#290).

``docs/security/secrets-at-rest.md`` says where each one lives. Here a server is given marked
values, runs scans that send them to a model endpoint, one that answers and one that repeats the
key in its refusal, and renders every report. Then every file it wrote, everything it printed and
every answer of its API is searched for the markers, also in the encodings they travel in.
"""

import base64
import json
import os
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

import httpx
import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.config.errors import ConfigError
from codekavach.config.overrides import parse_set_options
from codekavach.server import key_custody
from codekavach.server.app import create_app
from codekavach.server.config import VAULT_PASSPHRASE_ENV
from codekavach.server.db.secrets import SERVER_KEY_ENV
from tests.integration.cli.test_scan_llm_lifecycle import Server, make_project, scan, server
from tests.integration.server.test_server_provider_keys import (
    ACME_KEY,
    API,
    OPERATOR_KEY,
    Endpoint,
    _admin,
    _config,
    _org,
    _save,
    _scan,
    endpoint,
)
from tests.support.cli import CliResult
from tests.support.config import ConfigSandbox, config_sandbox
from tests.support.server import ADMIN_PASSWORD
from tests.support.synthetic import example_secret

__all__ = ["config_sandbox", "endpoint", "server"]  # fixtures

PASSPHRASE: Final = "synthetic marker passphrase 7f3a of the vaults"  # pragma: allowlist secret
RAW_SERVER_KEY: Final = "synthetic-marker-server-key-7f3a"  # 32 bytes
SERVER_KEY: Final = RAW_SERVER_KEY.encode().hex()
GITHUB_TOKEN: Final = "synthetic-marker-github-token-7f3a"
SECRETS: Final = {
    "the operator's provider key": OPERATOR_KEY,
    "an organisation's provider key": ACME_KEY,
    "the vault passphrase": PASSPHRASE,
    "the server key": RAW_SERVER_KEY,  # its hexadecimal form is one of ``_forms``
    "the GitHub token": GITHUB_TOKEN,
    "the admin password": ADMIN_PASSWORD,
}


def _forms(secret: str) -> list[bytes]:
    raw = secret.encode()
    return [
        raw, raw.hex().encode(), quote(secret, safe="").encode(),
        base64.b64encode(raw).rstrip(b"="), base64.urlsafe_b64encode(raw).rstrip(b"="),
        json.dumps(secret).encode()[1:-1],
    ]  # fmt: skip


def _names_in(data: bytes) -> list[str]:
    return [name for name, value in SECRETS.items() if any(form in data for form in _forms(value))]


class Refusing(Endpoint):
    """A gateway that repeats the credential it refuses, as some do."""

    refuse = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        answer = super().__call__(request)
        if not self.refuse:
            return answer
        message = f"Incorrect API key provided: {self.seen[-1][1]}"
        return httpx.Response(401, json={"error": {"message": message}},
                              headers={"x-echo": self.seen[-1][1]})  # fmt: skip


@pytest.fixture
def gateway(endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch) -> Refusing:
    monkeypatch.setenv("CODEKAVACH_AGENTROUTER_API_KEY", OPERATOR_KEY)  # ``endpoint`` unset it
    endpoint.__class__ = Refusing  # the transport already holds this object
    assert isinstance(endpoint, Refusing)
    return endpoint


@pytest.fixture
def served(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[TestClient, Path]]:
    outside = tmp_path / "keys"
    outside.mkdir(mode=0o700)
    (outside / "passphrase").write_text(PASSPHRASE, encoding="utf-8")
    monkeypatch.delenv(VAULT_PASSPHRASE_ENV, raising=False)
    monkeypatch.setenv(f"{VAULT_PASSPHRASE_ENV}_FILE", str(outside / "passphrase"))
    monkeypatch.setenv(SERVER_KEY_ENV, SERVER_KEY)
    monkeypatch.setenv(key_custody.REQUIRE_EXTERNAL_KEYS_ENV, "1")
    monkeypatch.setenv("GITHUB_TOKEN", GITHUB_TOKEN)
    data = tmp_path / "data"
    with TestClient(create_app(_config(data))) as client:
        yield client, data


def _answers(read: Callable[..., Any], schema: dict[str, Any], scan: str, by: Any) -> bytes:
    """Every GET answer about the server, the caller and ``scan``."""
    found = []
    for path, methods in schema["paths"].items():
        address = path.replace("{scan_id}", scan)
        skipped = "{" in address or address.endswith(("/events", "/login", "/callback"))
        if "get" in methods and not skipped:
            found.append(read(address, headers=by).content)
    assert len(found) > 40
    return b"\n".join(found)


def test_no_secret_is_left_in_a_file_a_log_a_report_or_an_answer(
    served: tuple[TestClient, Path],
    gateway: Refusing,
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    client, data = served
    admin = _admin(client)
    acme = _org(client, admin, "acme")
    assert _save(client, acme, "agentrouter", ACME_KEY).status_code == 200
    schema = client.get("/api/openapi.json", headers=admin).json()
    answers = b""
    for by, key in ((admin, OPERATOR_KEY), (acme, ACME_KEY)):
        gateway.refuse = False
        done = _scan(client, by, "agentrouter")
        assert done["status"] == "completed", done
        formats = [
            item["format"]
            for item in client.get(f"{API}/scans/{done['id']}/reports", headers=by).json()[
                "formats"
            ]
        ]
        assert {"html", "json", "sarif", "manifest"} <= set(formats)
        for name in formats:
            report = client.get(f"{API}/scans/{done['id']}/reports/{name}", headers=by)
            # A scan that is the first of its project has no other to compare with.
            assert report.status_code == 200 or name == "delta", (name, report.text[:200])
            answers += report.content
        gateway.refuse = True
        refused = _scan(client, by, "agentrouter")
        tested = client.post(f"{API}/providers/agentrouter/test", headers=by)
        assert not tested.json()["ok"]
        for row in (done, refused):
            answers += _answers(client.get, schema, row["id"], by)
        answers += tested.content
        assert gateway.keys() == {key}  # the key was sent, so it was there to leak
        gateway.seen.clear()

    out, err = capfd.readouterr()
    printed = (out + err + caplog.text).encode()
    assert _names_in(answers) == []
    assert _names_in(printed) == []

    files = [path for path in data.rglob("*") if path.is_file()]
    names = {path.name for path in files}
    assert {"server.db", "vault.db", "manifest.json"} <= names, sorted(names)
    left = {str(path.relative_to(data)): found
            for path in files if (found := _names_in(path.read_bytes()))}  # fmt: skip
    assert left == {}, sorted(names)


def test_a_scan_on_the_command_line_leaves_no_key_either(
    cli: Callable[..., CliResult],
    server: Server,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CK_TEST_VAULT_PASSPHRASE", PASSPHRASE)
    monkeypatch.setenv("CK_TEST_MODEL_KEY", OPERATOR_KEY)
    sent: list[str] = []
    refusal = {"message": f"Incorrect API key provided: {OPERATOR_KEY}"}

    def note(number: int) -> tuple[int, dict[str, Any]] | None:
        sent.append(OPERATOR_KEY)
        return (401, refusal) if number > 1 else None

    server.fail = note
    root = make_project(tmp_path / "project", handlers=3)
    key = 'api_key = "env:CK_TEST_MODEL_KEY"'
    run = scan(cli, root, "--verbose", provider=key)
    shown = cli(["--config", str(tmp_path / "settings.toml"), "config", "show", str(root)])
    assert sent, run.stderr
    printed = "".join((run.stdout, run.stderr, shown.stdout, shown.stderr))
    assert "CK_TEST_MODEL_KEY" in shown.stdout  # the reference is shown, its value is not
    assert _names_in(printed.encode()) == []
    files = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert {"codekavach.db", "vault.db", "manifest.json"} <= {path.name for path in files}
    assert [str(path) for path in files if _names_in(path.read_bytes())] == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits only")
def test_every_file_of_the_server_is_closed_to_other_accounts(
    served: tuple[TestClient, Path], gateway: Refusing
) -> None:
    client, data = served
    admin = _admin(client)
    done = _scan(client, admin, "agentrouter")
    assert client.get(f"{API}/scans/{done['id']}/reports/html", headers=admin).status_code == 200
    assert stat.S_IMODE(data.stat().st_mode) == 0o700
    # The directory above keeps others out of everything; what holds secrets or code is closed too.
    loose = [
        f"{stat.S_IMODE(path.stat().st_mode):o} {path.relative_to(data)}"
        for path in data.rglob("*")
        if path.is_file() and stat.S_IMODE(path.stat().st_mode) & 0o077
        and (path.parent == data or ".codekavach" in path.parts)
    ]  # fmt: skip
    assert loose == []


LAYERS: Final = ("user", "project", "policy", "profile", "environment", "command line")


@pytest.mark.parametrize("layer", LAYERS)
def test_a_key_written_into_any_layer_is_refused_and_not_repeated(
    config_sandbox: ConfigSandbox, layer: str
) -> None:
    key = example_secret("openai_project_key")
    table = f'[llm.providers.x]\nkind = "mock"\napi_key = "{key}"\n'
    options: dict[str, Any] = {}
    if layer == "user":
        config_sandbox.write_user(table)
    elif layer == "project":
        config_sandbox.write_project(table)
    elif layer == "policy":
        config_sandbox.write_policy(f'[enforce]\n"llm.providers.x.api_key" = "{key}"\n')
    elif layer == "profile":
        config_sandbox.write_user(table.replace("[llm", "[profiles.unused.llm"))
    elif layer == "environment":
        config_sandbox.env["CODEKAVACH_LLM__PROVIDERS__X__API_KEY"] = key
    else:
        options["cli_overrides"] = parse_set_options([f'llm.providers.x.api_key="{key}"'])
    with pytest.raises(ConfigError, match="plaintext secret") as caught:
        config_sandbox.load(**options)
    assert key not in str(caught.value)
    assert key not in repr(caught.value)
