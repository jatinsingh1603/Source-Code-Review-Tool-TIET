"""The ``airgapped`` category of ``codekavach doctor`` (E39-02)."""

import contextlib
import hashlib
import importlib
import json
import sys
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from codekavach.cli import doctor_checks
from codekavach.cli.context import CliContext
from codekavach.cli.doctor import CheckResult, CheckStatus, Outcome, run_check
from codekavach.config import Settings
from tests.support.cli import CliResult

Cli = Callable[..., CliResult]
REPO = Path(__file__).resolve().parents[3]
PROFILE = REPO / "src/codekavach/config/builtin_profiles/airgapped.toml"
NAMES = [
    "airgapped:grammars",
    "airgapped:rule-packs",
    "airgapped:mapping-tables",
    "airgapped:osv-snapshot",
    "airgapped:report-dependencies",
    "airgapped:vault-key",
    "airgapped:local-only",
]
CTX = cast("CliContext", SimpleNamespace(offline=True))
PASSPHRASE_ENV = "CK_TEST_AIRGAP_PASSPHRASE"


def airgapped_settings(**extra: Any) -> Settings:
    data: dict[str, Any] = tomllib.loads(PROFILE.read_text(encoding="utf-8"))
    data.setdefault("privacy", {})["vault"] = {
        "key_source": "passphrase",
        "passphrase": f"env:{PASSPHRASE_ENV}",
    }
    for section, values in extra.items():
        data.setdefault(section, {}).update(values)
    return Settings.model_validate(data)


def stage_mirror(directory: Path, *, days_old: int = 1) -> Path:
    """A mirror directory with one OSV snapshot and its manifest entry."""
    directory.mkdir(parents=True, exist_ok=True)
    payload = directory / "osv-PyPI.zip"
    payload.write_bytes(b"synthetic OSV snapshot")
    day = (datetime.now(UTC).date() - timedelta(days=days_old)).isoformat()
    manifest = {
        "files": {
            "osv:PyPI": {
                "path": payload.name,
                "sha256": hashlib.sha256(payload.read_bytes()).hexdigest(),
                "date": day,
                "notice": "OSV advisory data",
            }
        }
    }
    (directory / "snapshot.json").write_text(json.dumps(manifest), encoding="utf-8")
    return directory


def results(settings: Settings) -> dict[str, CheckResult]:
    return {
        check.name: run_check(check, CTX, timeout=30)
        for check in doctor_checks.airgapped_checks(settings)
    }


@pytest.fixture
def staged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    mirror = stage_mirror(tmp_path / "sca")
    monkeypatch.setenv("CODEKAVACH_SCA_MIRROR", str(mirror))
    monkeypatch.setenv(PASSPHRASE_ENV, "a synthetic passphrase for the test")
    return mirror


def test_the_checks_are_required_local_and_in_order() -> None:
    checks = doctor_checks.airgapped_checks(Settings())
    assert [check.name for check in checks] == NAMES
    assert all(check.category == "airgapped" for check in checks)
    assert all(check.required for check in checks)
    assert not any(check.needs_network for check in checks)


@pytest.mark.usefixtures("staged")
def test_a_staged_machine_with_the_airgapped_profile_passes() -> None:
    found = results(airgapped_settings())
    assert {name: found[name].status for name in NAMES} == dict.fromkeys(NAMES, CheckStatus.PASS)
    tables = found["airgapped:mapping-tables"].details
    assert tables["retrieved"]
    assert tables["cwe_catalogue"]
    assert isinstance(tables["frameworks"], dict)
    assert tables["frameworks"]["pci-dss"] == "reviewed"
    sources = found["airgapped:osv-snapshot"].details["sources"]
    assert isinstance(sources, dict)
    row = sources["osv:PyPI"]
    assert isinstance(row, dict)
    assert row["date"]
    assert "day(s) old" in found["airgapped:osv-snapshot"].summary


def test_a_missing_snapshot_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODEKAVACH_SCA_MIRROR", str(tmp_path / "empty"))
    found = results(airgapped_settings())["airgapped:osv-snapshot"]
    assert found.status is CheckStatus.FAIL
    assert found.remediation


def test_a_tampered_snapshot_fails(staged: Path) -> None:
    (staged / "osv-PyPI.zip").write_bytes(b"changed")
    found = results(airgapped_settings())["airgapped:osv-snapshot"]
    assert found.status is CheckStatus.FAIL
    assert "checksum" in found.summary


def test_an_old_snapshot_warns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mirror = stage_mirror(tmp_path / "old", days_old=400)
    monkeypatch.setenv("CODEKAVACH_SCA_MIRROR", str(mirror))
    found = results(airgapped_settings())["airgapped:osv-snapshot"]
    assert found.status is CheckStatus.WARN


@pytest.mark.usefixtures("staged")
def test_the_default_configuration_is_not_local_only() -> None:
    settings = Settings.model_validate(
        {"llm": {"providers": {"lab": {"kind": "anthropic", "model": "m"}}}}
    )
    found = results(settings)["airgapped:local-only"]
    assert found.status is CheckStatus.FAIL
    problems = found.details["problems"]
    assert isinstance(problems, list)
    assert "llm.allow_remote is true" in problems
    assert "sca.offline is off" in problems


@pytest.mark.usefixtures("staged")
def test_online_lookup_and_github_count_as_remote() -> None:
    settings = airgapped_settings(sca={"online_lookup": True})
    found = results(settings)["airgapped:local-only"]
    assert found.status is CheckStatus.FAIL
    assert found.details["problems"] == ["sca.online_lookup is on"]


def test_the_vault_key_sources(monkeypatch: pytest.MonkeyPatch, staged: Path) -> None:
    del staged
    monkeypatch.delenv(PASSPHRASE_ENV)
    assert results(airgapped_settings())["airgapped:vault-key"].status is CheckStatus.FAIL
    monkeypatch.setenv(PASSPHRASE_ENV, "a synthetic passphrase for the test")
    assert results(airgapped_settings())["airgapped:vault-key"].status is CheckStatus.PASS


@pytest.mark.usefixtures("staged")
def test_a_missing_grammar_fails_and_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    def load(language: str) -> str:
        if language == "go":
            raise LookupError(language)
        return "1.0"

    monkeypatch.setattr(doctor_checks, "load_backend", lambda *_a, **_k: load)
    settings = airgapped_settings(project={"languages": ["python", "go"]})
    found = results(settings)["airgapped:grammars"]
    assert found.status is CheckStatus.FAIL
    assert found.details["missing"] == ["go"]
    assert "go" in found.summary


@pytest.mark.usefixtures("staged")
def test_a_missing_report_library_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    real = importlib.import_module

    def fake(name: str) -> object:
        if name == "weasyprint":
            raise OSError("cannot load library 'pango'")
        return real(name)

    monkeypatch.setattr(importlib, "import_module", fake)
    settings = airgapped_settings(reporting={"formats": ["html", "pdf"]})
    found = results(settings)["airgapped:report-dependencies"]
    assert found.status is CheckStatus.FAIL
    assert found.details["missing"] == ["weasyprint"]


def _lookup(host: str, port: int) -> None:
    """Raise the audit event ``socket.getaddrinfo`` raises, without a real lookup.

    The unit suite runs with sockets disabled, so the probes raise the same audit events the
    socket module raises before it touches the network; the hook sees no difference.
    """
    sys.audit("socket.getaddrinfo", host, port, 0, 0, 0)


def _connect(host: str, port: int) -> None:
    sys.audit("socket.connect", None, (host, port))


def test_a_connection_attempt_fails_the_check_naming_the_address() -> None:
    def reaches_out(_ctx: CliContext) -> Outcome:
        _lookup("advisories.example.invalid", 443)
        return Outcome(CheckStatus.PASS, "unreachable")

    outcome = doctor_checks.no_network(reaches_out)(CTX)
    assert outcome.status is CheckStatus.FAIL
    assert "advisories.example.invalid:443" in outcome.summary
    assert outcome.details["attempted"] == ["advisories.example.invalid:443"]


def test_a_swallowed_attempt_still_fails() -> None:
    def swallows(_ctx: CliContext) -> Outcome:
        with contextlib.suppress(OSError):
            _connect("198.51.100.7", 80)
        return Outcome(CheckStatus.PASS, "looks fine")

    outcome = doctor_checks.no_network(swallows)(CTX)
    assert outcome.status is CheckStatus.FAIL
    assert "198.51.100.7:80" in outcome.summary


def test_loopback_is_allowed_and_the_guard_ends_with_the_probe() -> None:
    def local(_ctx: CliContext) -> Outcome:
        _lookup("localhost", 11434)
        _connect("127.0.0.1", 11434)
        return Outcome(CheckStatus.PASS, "local model runner")

    assert doctor_checks.no_network(local)(CTX).status is CheckStatus.PASS
    _lookup("advisories.example.invalid", 443)  # outside a guarded probe the hook does nothing


@pytest.mark.parametrize(
    ("event", "args", "expected"),
    [
        ("socket.connect", (None, ("203.0.113.9", 443)), "203.0.113.9:443"),
        ("socket.connect", (None, ("127.0.0.1", 8080)), None),
        ("socket.connect", (None, "/run/dbus/socket"), None),
        ("socket.sendto", (None, ("2001:db8::1", 53, 0, 0)), "2001:db8::1:53"),
        (
            "socket.getaddrinfo",
            (b"mirror.example.invalid", 443, 0, 0, 0),
            "mirror.example.invalid:443",
        ),
        ("socket.getaddrinfo", ("::1", 80, 0, 0, 0), None),
        ("socket.bind", (None, ("192.0.2.10", 80)), None),
    ],
)
def test_the_audited_address(event: str, args: tuple[object, ...], expected: str | None) -> None:
    assert doctor_checks._host_of(event, args) == expected


def test_the_category_is_built_only_on_request(cli: Cli, project_dir: Path) -> None:
    listed = cli(["doctor", "--list", "--json"], cwd=project_dir)
    names = {entry["name"] for entry in listed.json["data"]["checks"]}
    assert not names & set(NAMES)
    asked = cli(["doctor", "--list", "--category", "airgapped", "--json"], cwd=project_dir)
    assert [entry["name"] for entry in asked.json["data"]["checks"]] == NAMES
    one = cli(["doctor", "--list", "--check", "airgapped:local-only", "--json"], cwd=project_dir)
    assert [entry["name"] for entry in one.json["data"]["checks"]] == ["airgapped:local-only"]


def test_a_failed_airgapped_check_exits_1(cli: Cli, project_dir: Path) -> None:
    result = cli(
        ["--offline", "doctor", "--check", "airgapped:local-only", "--json"], cwd=project_dir
    )
    assert result.exit_code == 1
    (entry,) = result.json["data"]["checks"]
    assert entry["status"] == "fail"


def test_an_invalid_configuration_keeps_the_category(cli: Cli, project_dir: Path) -> None:
    (project_dir / "codekavach.toml").write_text(
        "[llm]\nallow_remote = 'maybe'\n", encoding="utf-8"
    )
    result = cli(
        ["doctor", "--list", "--category", "airgapped", "--json", "--trust-project-config"],
        cwd=project_dir,
    )
    names = [entry["name"] for entry in result.json["data"]["checks"]]
    assert names == ["airgapped:settings"]
