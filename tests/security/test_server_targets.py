"""Every address and every path the server takes from a person, tried with hostile values (#290).

``FIELDS`` names each request field that holds one and the test that attacks it. A new field of
that kind fails ``test_every_address_and_path_of_the_api_has_a_test`` until somebody decides what
may be written in it.
"""

import io
import re
import subprocess
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Final

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.jobs import workspace
from tests.support.server import ADMIN_PASSWORD

API: Final = "/api/v1"
MARKER: Final = "outside-the-project-7f3a"
FILES: Final = Path(__file__).resolve().parents[1]
HOLDS_A_TARGET: Final = re.compile(
    r"(^|_)(address|base|callback|command|dir|endpoint|file|filename|folder|host|issuer|path|proxy"
    r"|ref|refs|redirect|repo|root|sarif|toml|uri|url|webhook)s?($|_)"
)
DECISIONS: Final = "integration/server/test_server_decisions.py"
KEY_REFS: Final = "unit/server/test_key_refs.py"
HERE: Final = "security/test_server_targets.py"
# field -> where it is attacked: the file and the test
FIELDS: Final[dict[str, tuple[str, str]]] = {
    "SourceBody.url": (HERE, "test_a_clone_address_that_leads_inside_is_refused"),
    "SourceBody.ref": (HERE, "test_a_ref_is_never_an_option_of_git"),
    "SourceBody.path": (HERE, "test_a_directory_on_the_server_is_not_the_servers_own"),
    "ScanCreate.diff_ref": (HERE, "test_a_ref_is_never_an_option_of_git"),
    "DecisionBody.path": (DECISIONS, "test_a_path_in_a_proposal_opens_no_file"),
    "DecisionBody.function_file": (DECISIONS, "test_a_path_in_a_proposal_opens_no_file"),
    "ProtectCodeBody.path": (HERE, "test_a_path_in_a_question_opens_no_file"),
    "ProviderDefinitionBody.endpoint": (HERE, "test_a_provider_address_inside_is_refused"),
    "NewProviderBody.endpoint": (HERE, "test_a_provider_address_inside_is_refused"),
    "ProviderTermsBody.docs_url": (HERE, "test_a_link_to_terms_is_a_web_page"),
    "SettingsBody.provider_key_refs": (KEY_REFS, "test_any_other_reference_is_refused"),
    "TenantCreate.vault_key_ref": (HERE, "test_a_reference_reads_no_file_of_the_server"),
    "VaultKeyBody.vault_key_ref": (HERE, "test_a_reference_reads_no_file_of_the_server"),
    "GithubSyncBody.token_ref": (HERE, "test_a_reference_reads_no_file_of_the_server"),
    "GithubSyncBody.repo": (HERE, "test_a_repository_name_is_no_address"),
    "PolicyBody.toml": (HERE, "test_a_policy_text_opens_no_file"),
    "PolicyValidateBody.toml": (HERE, "test_a_policy_text_opens_no_file"),
    "upload_archive.file": (HERE, "test_an_upload_writes_only_its_own_file"),
    "upload_sarif.file": (HERE, "test_a_sarif_file_names_no_file_outside_the_project"),
    "GET /api/v1/policy/explain.path": (HERE, "test_a_path_in_a_question_opens_no_file"),
    "GET /api/v1/findings.path": (HERE, "test_a_path_in_a_question_opens_no_file"),
    "GET /api/v1/scans/{scan_id}/findings.path": (HERE, "test_a_path_in_a_question_opens_no_file"),
}  # fmt: skip


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    def git(*_args: Any, **_options: Any) -> Any:
        raise AssertionError("a refused address must not reach git")

    monkeypatch.setattr(workspace, "clone_git", git)
    monkeypatch.setattr(workspace, "_system_resolver", lambda _host: ["140.82.112.3"])
    config = ServerConfig(
        data_dir=tmp_path / "data", ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
        force_password_change=False, seed=False,
    )  # fmt: skip
    with TestClient(create_app(config), raise_server_exceptions=False) as test_client:
        body = {"username": "admin", "password": ADMIN_PASSWORD}
        token = test_client.post(f"{API}/auth/login", json=body).json()["token"]
        test_client.cookies.clear()
        test_client.headers["Authorization"] = f"Bearer {token}"
        yield test_client


def _project(client: TestClient, **source: Any) -> Any:
    return client.post(f"{API}/projects", json={"name": "Core", "source": source})


def _code(answer: Any) -> str:
    assert 400 <= answer.status_code < 500, answer.text
    return str(answer.json()["error"]["code"])


def _requests(app: Any) -> set[str]:
    document = app.openapi()
    found = set()
    for name, schema in document["components"]["schemas"].items():
        short = re.sub(r"^Body_(.+?)_api_v1_.*$", r"\1", name)
        used = short != name or name.endswith(("Body", "Create"))
        found |= {f"{short}.{field}" for field in schema.get("properties", {}) if used}
    for path, methods in document["paths"].items():
        for method, operation in methods.items():
            found |= {f"{method.upper()} {path}.{item['name']}"
                      for item in operation.get("parameters", [])}  # fmt: skip
    return found


def test_every_address_and_path_of_the_api_has_a_test(client: TestClient) -> None:
    fields = _requests(client.app)
    targets = {name for name in fields if HOLDS_A_TARGET.search(name.rpartition(".")[2])}
    assert targets == set(FIELDS)
    for file, test in FIELDS.values():
        assert f"def {test}(" in (FILES / file).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1", "10.1.2.3", "192.168.0.7", "172.16.4.4", "0.0.0.0",  # noqa: S104
        "169.254.169.254",  # the credentials of a cloud instance
        "100.100.100.200",  # the same, in the shared range of another cloud
        "::1", "fe80::1", "fd00:ec2::254", "::ffff:10.0.0.1", "ff02::1",
        "64:ff9b::a9fe:a9fe",  # 169.254.169.254 through NAT64
        "2002:a00:1::1",  # 10.0.0.1 through 6to4
    ],
)  # fmt: skip
def test_a_clone_address_that_leads_inside_is_refused(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, address: str
) -> None:
    monkeypatch.setattr(workspace, "_system_resolver", lambda _host: ["140.82.112.3", address])
    answer = _project(client, type="git", url="https://github.com/kavachbank/core")
    assert _code(answer) == "git_host_private"


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/a/b", "file:///etc/passwd", "ssh://github.com/a/b", "ext::sh -c id",
        "git@github.com:a/b", "https://169.254.169.254/latest", "https://2130706433/a",
        "https://[::1]/a", "https://github.com@evil.example/a", "https://evil.example/github.com",
        "https://github.com.evil.example/a/b", "https://github.com\\@evil.example/a", "/etc", "",
    ],
)  # fmt: skip
def test_only_a_listed_host_over_https_is_cloned(client: TestClient, url: str) -> None:
    assert _code(_project(client, type="git", url=url)).startswith("git_")
    assert client.get(f"{API}/projects").json() == []


def test_the_address_is_judged_again_when_the_scan_clones(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name may point elsewhere by the time the scan runs."""
    project = _project(client, type="git", url="https://github.com/kavachbank/core").json()["id"]
    monkeypatch.setattr(workspace, "_system_resolver", lambda _host: ["169.254.169.254"])
    scan = client.post(f"{API}/projects/{project}/scans", json={"send": False}).json()["id"]
    client.app.state.server.runner.wait(scan, timeout=60)  # type: ignore[attr-defined]
    row = client.get(f"{API}/scans/{scan}").json()
    assert row["status"] == "failed"
    assert "non-public address" in str(row)


def test_git_follows_no_redirect_and_no_other_protocol(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[list[str]] = []

    def run(command: list[str], **_options: Any) -> None:
        seen.append(command)
        raise subprocess.CalledProcessError(128, command, stderr=b"")

    monkeypatch.setattr("codekavach.server.jobs.workspace.subprocess.run", run)
    with pytest.raises(workspace.IntakeError):
        workspace.clone_git("https://github.com/a/b", tmp_path / "into")
    (command,) = seen
    for setting in ("http.followRedirects=false", "protocol.file.allow=never",
                    "protocol.ext.allow=never", "core.hooksPath=/dev/null",
                    "core.symlinks=false"):  # fmt: skip
        assert command[command.index(setting) - 1] == "-c"
    assert command[-3] == "--"  # what follows is an address and a directory, never an option


@pytest.mark.parametrize("ref", ["--upload-pack=touch /tmp/x", "-u", "main\n--x", "a b", "a\x00b"])
def test_a_ref_is_never_an_option_of_git(client: TestClient, ref: str) -> None:
    url = "https://github.com/kavachbank/core"
    assert _code(_project(client, type="git", url=url, ref=ref)) == "git_ref_invalid"
    project = _project(client, type="git", url=url).json()["id"]
    asked = client.post(
        f"{API}/projects/{project}/scans", json={"mode": "diff", "diff_ref": ref, "send": False}
    )
    assert _code(asked) == "diff_ref_invalid"


def test_a_directory_on_the_server_is_not_the_servers_own(
    client: TestClient, tmp_path: Path
) -> None:
    data = tmp_path / "data"
    (tmp_path / "link").symlink_to(data)
    (tmp_path / "code").mkdir()
    (tmp_path / "file.py").write_text("x = 1\n", encoding="utf-8")
    for path in (data, data / "uploads", tmp_path, tmp_path / "link", Path("/"),
                 tmp_path / "code" / ".." / "data"):  # fmt: skip
        (data / "uploads").mkdir(exist_ok=True)
        answer = _project(client, type="path", path=str(path))
        assert _code(answer) == "path_source_forbidden", path
    for path in (tmp_path / "file.py", tmp_path / "none"):
        assert _code(_project(client, type="path", path=str(path))) == "source_not_found"
    assert _code(_project(client, type="path", path="a\x00b")) == "source_not_found"


def test_a_link_in_a_directory_brings_nothing_from_outside(tmp_path: Path) -> None:
    code, outside = tmp_path / "code", tmp_path / "outside"
    code.mkdir()
    outside.mkdir()
    (outside / "secret.py").write_text(f"NOTE = '{MARKER}'\n", encoding="utf-8")
    (code / "app.py").write_text("x = 1\n", encoding="utf-8")
    (code / "file.py").symlink_to(outside / "secret.py")
    (code / "folder").symlink_to(outside)
    copied = workspace.copy_tree(code, tmp_path / "copy")
    assert [item.name for item in copied.rglob("*")] == ["app.py"]


def test_an_upload_writes_only_its_own_file(client: TestClient, tmp_path: Path) -> None:
    project = _project(client, type="upload").json()["id"]

    def send(name: str, entry: str) -> Any:
        bundle = io.BytesIO()
        with zipfile.ZipFile(bundle, "w") as archive:
            archive.writestr("app.py", "x = 1\n")
            archive.writestr(entry, MARKER)
        return client.post(f"{API}/projects/{project}/upload",
                           files={"file": (name, bundle.getvalue())})  # fmt: skip

    assert send("../../../escaped.zip", "b.py").json()["file"] == "escaped.zip"
    for entry in ("../escaped.py", "/tmp/escaped.py", "C:/escaped.py", "a/../../escaped.py",
                  "..\\escaped.py"):  # fmt: skip
        assert _code(send("a.zip", entry)).startswith("archive_"), entry
    kept = list(tmp_path.rglob("*escaped*"))
    assert kept == [tmp_path / "data" / "uploads" / project / "escaped.zip"]


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://169.254.169.254/latest", "https://169.254.169.254/v1", "http://localhost:11434",
        "https://127.0.0.1/v1", "https://[::1]/v1", "https://2130706433/v1", "file:///etc/passwd",
        "https://not-on-the-list.example/v1", "https://api.openai.com@evil.example/v1",
        "https://user:pw@api.openai.com/v1",  # pragma: allowlist secret
    ],
)  # fmt: skip
def test_a_provider_address_inside_is_refused(client: TestClient, endpoint: str) -> None:
    house = {"wire": "openai-chat", "endpoint": endpoint, "model": "house-1"}
    before = client.get(f"{API}/providers/definitions").json()
    refused = {"endpoint_not_allowed", "validation_error"}  # the second: not http or https at all
    assert (
        _code(client.post(f"{API}/providers/definitions", json={"id": "house", **house})) in refused
    )
    assert client.get(f"{API}/providers/definitions").json() == before == []
    good = {"id": "house", "preset": "groq", "model": "house-1"}
    assert client.post(f"{API}/providers/definitions", json=good).status_code == 201
    changed = client.put(f"{API}/providers/definitions/house", json=house)
    assert _code(changed) in refused
    (kept,) = client.get(f"{API}/providers/definitions").json()
    assert kept["preset"] == "groq"


@pytest.mark.parametrize("url", ["javascript:alert(1)", "http://a.example", "https://a b", "//a"])
def test_a_link_to_terms_is_a_web_page(client: TestClient, url: str) -> None:
    from pydantic import ValidationError  # noqa: PLC0415

    from codekavach.server.schemas import ProviderTermsBody  # noqa: PLC0415

    with pytest.raises(ValidationError) as caught:
        ProviderTermsBody.model_validate({"docs_url": url})
    assert "docs_url" in str(caught.value)


@pytest.mark.parametrize("ref", ["file:/etc/passwd", "file:../server.key", "env:PATH"])
def test_a_reference_reads_no_file_of_the_server(client: TestClient, ref: str) -> None:
    from codekavach.server.errors import ApiError  # noqa: PLC0415
    from codekavach.server.github import sync_scan  # noqa: PLC0415

    key = {"vault_key_custody": "operator", "vault_key_ref": ref}
    refused = {"key_ref_not_allowed", "invalid_tenant"}  # the second: no reference at all
    created = client.post(f"{API}/orgs", json={"name": "Acme", "slug": "acme", **key})
    assert _code(created) in refused
    default = client.get(f"{API}/orgs").json()[0]["id"]
    assert _code(client.put(f"{API}/orgs/{default}/vault-key", json=key)) in refused
    with pytest.raises(ApiError) as caught:
        sync_scan([], repo="a/b", token_ref=ref, dry_run=True, allowed_refs=("env:GITHUB_TOKEN",))
    assert caught.value.code == "token_ref_not_allowed"


def test_a_repository_name_is_no_address(client: TestClient) -> None:
    """``../user`` would send the server's token to another part of GitHub's API."""

    def ask(repo: str) -> str:
        answer = client.post(f"{API}/scans/scn_none/sync/github", json={"repo": repo})
        return f"{_code(answer)} {answer.json()['error']['message']}"

    for repo in ("../user", "a/..", "./b", "a/.", "https://evil.example/a", "a/../../user",
                 "a/b?x=y", "a/b#c", "a"):  # fmt: skip
        assert ask(repo).startswith("validation_error body.repo"), repo
    for repo in ("kavachbank/core", "a_b/.github", "a-1/x.y-z_"):
        assert ask(repo).startswith("not_found"), repo


def test_a_policy_text_opens_no_file(client: TestClient, tmp_path: Path) -> None:
    (tmp_path / "other.toml").write_text(f"# {MARKER}\n", encoding="utf-8")
    text = f'policy_version = 1\nextends = "{tmp_path}/other.toml"\n'
    checked = client.post(f"{API}/policy/validate", json={"toml": text})
    assert checked.json()["valid"] is False
    assert MARKER not in checked.text
    _code(client.put(f"{API}/policy", json={"toml": text}))


def test_a_sarif_file_names_no_file_outside_the_project(tmp_path: Path) -> None:
    """The dashboard shows the line of a step; the step's path came out of an imported file."""
    from codekavach.server.results import _line_text  # noqa: PLC0415

    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "secret.py").write_text(MARKER, encoding="utf-8")
    (source / "link.py").symlink_to(tmp_path / "secret.py")
    assert _line_text(source, "app.py", 1) == "x = 1"
    for path in ("../secret.py", str(tmp_path / "secret.py"), "link.py", "a/../../secret.py", "."):
        assert _line_text(source, path, 1) is None, path


OUTSIDE: Final = ("../../../../etc/passwd", "/etc/passwd", "..%2f..%2fetc%2fpasswd", "a\x00b")


@pytest.mark.parametrize("path", OUTSIDE)
def test_a_path_in_a_question_opens_no_file(client: TestClient, path: str) -> None:
    for url in (f"{API}/policy/explain", f"{API}/findings", f"{API}/scans/scn_none/findings"):
        answer = client.get(url, params={"path": path})
        assert answer.status_code < 500, answer.text
        assert "root:" not in answer.text
    project = _project(client, type="upload").json()["id"]
    code = client.post(f"{API}/projects/{project}/protected/code", json={"path": path})
    # The last two are odd names inside the project, which has no scan to look in yet.
    assert _code(code) == ("invalid_path" if path in OUTSIDE[:2] else "no_scan")


def test_trace_is_not_answered(client: TestClient) -> None:
    for path in ("/", f"{API}/healthz", f"{API}/projects"):
        answer = client.request("TRACE", path, headers={"X-Probe": MARKER})
        assert answer.status_code in {404, 405}, path
        assert MARKER not in answer.text


def test_a_name_in_an_address_opens_no_file(client: TestClient) -> None:
    """Every identifier of every GET route, replaced by a way out of the data directory."""
    tried = 0
    read: Callable[[str], Any] = client.get
    for path, methods in client.app.openapi()["paths"].items():  # type: ignore[attr-defined]
        if "get" not in methods or "{" not in path:
            continue
        for name in ("..%2f..%2f..%2f..%2fetc%2fpasswd", "%2fetc%2fpasswd", "..", "%00"):
            answer = read(re.sub(r"\{[^}]+\}", name, path))
            tried += 1
            assert answer.status_code < 500, f"{path}: {answer.text}"
            assert "root:" not in answer.text, path
    assert tried > 100
