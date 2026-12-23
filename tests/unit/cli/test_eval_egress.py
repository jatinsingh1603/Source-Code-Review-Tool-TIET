"""``codekavach eval`` obeys the controls of ``codekavach scan`` (#279).

``run_scan`` is replaced by a recorder, so a test sees whether a scan was reached, and with which
settings and consent, without running one.
"""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.pipeline.context import ConsentDecision
from codekavach.eval import scanrun
from codekavach.eval.controls import RunControls
from codekavach.eval.datasets.layouts import load_dataset
from codekavach.eval.errors import PrivacyRefusal
from tests.support.cli import CliResult
from tests.support.config import to_toml

Cli = Callable[..., CliResult]
KEY = {"LAB_KEY": "synthetic-value"}  # pragma: allowlist secret
USER_CONFIG = """
[llm.providers.lab]
kind = "openai-compatible"
base_url = "https://llm.example.com/v1"
model = "lab-1"
api_key = "env:LAB_KEY"

[privacy.egress]
provider_host_allowlist = ["llm.example.com"]
"""


class ScanReachedError(Exception):
    """The harness started a scan."""


class Recorder:
    """Stands in for ``run_scan``; keeps what it was called with and stops the evaluation."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, dict[str, Any]]] = []

    def __call__(self, loaded: Any, _target: str, **kwargs: Any) -> Any:
        self.calls.append((loaded.settings, kwargs))
        raise ScanReachedError

    @property
    def sending(self) -> list[tuple[Any, dict[str, Any]]]:
        """The scans that may send something: every arm but ``engines-only``."""
        return [call for call in self.calls if not call[1]["no_send"]]


@pytest.fixture
def scans(monkeypatch: pytest.MonkeyPatch) -> Recorder:
    recorder = Recorder()
    monkeypatch.setattr(scanrun, "run_scan", recorder)
    return recorder


@pytest.fixture
def home(tmp_path: Path) -> Path:
    root = tmp_path / "home-of-user"
    root.mkdir()
    (root / "config.toml").write_text(USER_CONFIG, encoding="utf-8")
    return root


def dataset(root: Path, *, synthetic: bool) -> Path:
    root.mkdir(exist_ok=True)
    (root / "app.py").write_text("import os\n\n\ndef run(name):\n    os.system(name)\n")
    (root / "ground-truth.json").write_text(
        json.dumps(
            {
                "name": "toy",
                "synthetic": synthetic,
                "vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 5}],
            }
        )
    )
    return root


@pytest.fixture
def real_code(tmp_path: Path) -> Path:
    return dataset(tmp_path / "real", synthetic=False)


def evaluate(
    cli: Cli, home: Path, data: Path, *extra: str, before: tuple[str, ...] = (), **env: str
) -> CliResult:
    words = [*before, "eval", "leakage", "--dataset", str(data), "--provider", "lab", *extra]
    return cli(words, cwd=home, home=home, env={"CODEKAVACH_HOME": str(home), **KEY, **env})


@pytest.mark.parametrize("kind", ["detection", "leakage", "techniques"])
def test_offline_refuses_a_remote_provider_before_any_scan(
    kind: str, cli: Cli, home: Path, real_code: Path, scans: Recorder
) -> None:
    result = cli(
        ["--offline", "eval", kind, "--dataset", str(real_code), "--provider", "lab",
         "--accept-egress"],
        cwd=home, home=home, env={"CODEKAVACH_HOME": str(home), **KEY},
    )  # fmt: skip
    assert result.exit_code == 2, result.stderr
    assert "allow_remote is false" in result.stderr
    assert scans.calls == []


@pytest.mark.parametrize("kind", ["detection", "leakage", "techniques"])
def test_a_remote_provider_without_consent_is_refused_before_any_scan(
    kind: str, cli: Cli, home: Path, real_code: Path, scans: Recorder
) -> None:
    result = cli(
        ["eval", kind, "--dataset", str(real_code), "--provider", "lab"],
        cwd=home, home=home, env={"CODEKAVACH_HOME": str(home), **KEY},
    )  # fmt: skip
    assert result.exit_code == 3, result.stderr
    assert "error[consent_required]" in result.stderr
    assert "goes to provider lab" in result.stderr, "what would be sent is shown first"
    assert scans.calls == []


def test_the_flag_grants_consent_and_the_user_configuration_defines_the_provider(
    cli: Cli, home: Path, real_code: Path, scans: Recorder
) -> None:
    evaluate(cli, home, real_code, "--accept-egress")
    [(settings, kwargs)] = scans.calls
    assert settings.llm.default_provider == "lab"
    assert settings.llm.providers["lab"].host == "llm.example.com"
    assert kwargs["consent"] == ConsentDecision(granted=True, source="flag")


def test_real_code_goes_to_a_remote_provider_at_the_configured_level_only(
    cli: Cli, home: Path, real_code: Path, scans: Recorder, tmp_path: Path
) -> None:
    result = evaluate(cli, home, real_code, "--accept-egress")
    assert "NOT marked synthetic" in result.stderr and "at L3" in result.stderr
    assert [settings.privacy.level.value for settings, _ in scans.calls] == ["L3"]
    scans.calls.clear()
    result = evaluate(cli, home, dataset(tmp_path / "made-up", synthetic=True), "--accept-egress")
    assert "at L1, L2, L3, L4" in " ".join(result.stderr.split())


def test_the_consent_covers_the_least_strict_level_asked_for(
    cli: Cli, home: Path, real_code: Path, scans: Recorder
) -> None:
    env = {"CODEKAVACH_HOME": str(home), **KEY}
    granted = cli(
        ["privacy", "consent", "grant", "--provider", "lab", "--level", "L3", "--yes"],
        cwd=home, home=home, env=env,
    )  # fmt: skip
    assert granted.exit_code == 0, granted.stderr
    refused = evaluate(cli, home, real_code, "--level", "L3", "--level", "L1")
    assert refused.exit_code == 3 and scans.calls == []
    evaluate(cli, home, real_code, "--level", "L3")
    assert scans.calls[0][1]["consent"] == ConsentDecision(granted=True, source="user-file")


def policy(tmp_path: Path, **sections: Any) -> str:
    path = tmp_path / "policy.toml"
    path.write_text(
        to_toml(
            {
                "policy_version": 1,
                "organisation": "Example Bank Ltd",
                "enforcement": "reject",
                "expires": (datetime.now(UTC).date() + timedelta(days=30)).isoformat(),
                **sections,
            }
        )
    )
    return str(path)


def test_the_floor_of_an_organisation_policy_applies(
    cli: Cli, home: Path, real_code: Path, scans: Recorder, tmp_path: Path
) -> None:
    floor = policy(tmp_path, privacy={"min_level": "L3"})
    result = cli(
        ["eval", "leakage", "--dataset", str(real_code), "--level", "L4", "--level", "L1"],
        cwd=home, home=home, env={"CODEKAVACH_HOME": str(home), "CODEKAVACH_ORG_POLICY": floor},
    )  # fmt: skip
    assert result.exit_code == 2, result.stderr
    assert "L1" in result.stderr and "L3" in result.stderr
    assert scans.calls == [], "L4 is permitted, but no arm may run when one is refused"


def test_the_default_levels_leave_out_what_the_policy_forbids(
    cli: Cli, home: Path, real_code: Path, scans: Recorder, tmp_path: Path
) -> None:
    floor = policy(tmp_path, privacy={"min_level": "L3"})
    cli(
        ["eval", "leakage", "--dataset", str(real_code)],
        cwd=home, home=home, env={"CODEKAVACH_HOME": str(home), "CODEKAVACH_ORG_POLICY": floor},
    )  # fmt: skip
    assert [settings.privacy.level.value for settings, _ in scans.calls] == ["L3"]


def test_a_policy_that_forbids_remote_providers_applies(
    cli: Cli, home: Path, real_code: Path, scans: Recorder, tmp_path: Path
) -> None:
    forbidding = policy(tmp_path, llm={"allow_remote": False})
    result = evaluate(cli, home, real_code, "--accept-egress", CODEKAVACH_ORG_POLICY=forbidding)
    assert result.exit_code == 2, result.stderr
    assert scans.calls == []


def test_a_policy_file_that_is_missing_stops_the_evaluation(
    cli: Cli, home: Path, real_code: Path, scans: Recorder, tmp_path: Path
) -> None:
    result = cli(
        ["eval", "leakage", "--dataset", str(real_code)],
        cwd=home, home=home,
        env={"CODEKAVACH_HOME": str(home), "CODEKAVACH_ORG_POLICY": str(tmp_path / "gone.toml")},
    )  # fmt: skip
    assert result.exit_code == 2 and "CK-CFG-05" in result.stderr
    assert scans.calls == []


def test_the_harness_allows_no_remote_provider_the_user_forbade(
    cli: Cli, home: Path, real_code: Path, scans: Recorder
) -> None:
    (home / "config.toml").write_text(f"[llm]\nallow_remote = false\n{USER_CONFIG}")
    result = evaluate(cli, home, real_code, "--accept-egress")
    assert result.exit_code == 2 and "allow_remote is false" in result.stderr
    assert scans.calls == []


def test_an_unknown_provider_is_refused(
    cli: Cli, home: Path, real_code: Path, scans: Recorder
) -> None:
    result = cli(
        ["eval", "detection", "--dataset", str(real_code), "--provider", "nosuch"],
        cwd=home, home=home, env={"CODEKAVACH_HOME": str(home)},
    )  # fmt: skip
    assert result.exit_code == 2
    assert "error[unknown_provider]: unknown provider 'nosuch'" in result.stderr
    assert "lab" in result.stderr, "the providers that exist are listed"
    assert scans.calls == []


def test_the_global_options_choose_provider_and_level(
    cli: Cli, home: Path, real_code: Path, scans: Recorder
) -> None:
    cli(
        ["--privacy-level", "L4", "--provider", "mock", "eval", "leakage", "--dataset",
         str(real_code)],
        cwd=home, home=home, env={"CODEKAVACH_HOME": str(home)},
    )  # fmt: skip
    [(settings, kwargs)] = scans.calls
    assert settings.privacy.level.value == "L4" and settings.llm.default_provider == "mock"
    assert kwargs["consent"] is None


def test_a_caller_that_skips_the_check_still_cannot_send(
    home: Path, real_code: Path, scans: Recorder
) -> None:
    controls = RunControls(env={"CODEKAVACH_HOME": str(home), **KEY})
    with pytest.raises(PrivacyRefusal):
        scanrun.scan_dataset(load_dataset(real_code), level="L3", provider="lab", controls=controls)
    assert scans.calls == []
