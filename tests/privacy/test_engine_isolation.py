"""External engines run isolated: hidden repository configuration, a clean child, no network.

Issue #256 asks for behaviour rather than intent, because a repository-supplied linter
configuration can run code (``docs/research/INSIGHTS.md`` section 7). For every engine adapter
registered under the ``codekavach.engines`` entry points this module plants each configuration file
the engine would honour, with a body that would write a marker if it ran, then checks that:

* the read-only view the engine is given no longer contains any of them, at any depth, and the
  hidden copies sit outside the view;
* the invocation built over that view names none of them and carries no secret-shaped value, even
  when the parent's environment holds some under names nobody listed;
* a real child started by the subprocess sandbox sees no secret-shaped value and, where the sandbox
  can isolate the network, has no interface but loopback.

The engines themselves need not be installed: the checks are on what CodeKavach hands them. A real
engine run with a hostile configuration is the nightly tier's job (``requires_engine``).
"""

import json
import os
import re
import sys
from collections.abc import Iterator
from importlib.metadata import entry_points
from pathlib import Path

import pytest

from codekavach.analysis.engines.base import OUTPUT_TOKEN, EngineAdapter
from codekavach.analysis.engines.sandbox import SandboxRequest, SubprocessSandbox
from codekavach.analysis.engines.worktree import (
    materialise_readonly,
    neutralise_repo_config,
    remove_view,
)
from codekavach.config import Settings
from codekavach.core.models import Language
from tests.support.engines import FAKE_ENGINE, source_file

ADAPTERS: dict[str, EngineAdapter] = {
    point.name: point.load()() for point in entry_points(group="codekavach.engines")
}
CONFIGURED = sorted(name for name, adapter in ADAPTERS.items() if adapter.spec.config_filenames)
SOURCES = {
    "app.py": Language.PYTHON,
    "app.js": Language.JAVASCRIPT,
    "main.go": Language.GO,
    "App.java": Language.JAVA,
    "tool.c": Language.C,
    "page.php": Language.PHP,
    "model.rb": Language.RUBY,
    "Main.kt": Language.KOTLIN,
}
MARKER = "engine-config-was-loaded"
HOSTILE_BODY = f"require('fs').writeFileSync('/tmp/{MARKER}', 'x')  # {MARKER}\n"
# Synthetic values in the shapes the secret detectors know; none is a real credential.
PLANTED_SECRETS = {
    "TEAM_DEPLOY_TOKEN": "ghp_"
    + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",  # pragma: allowlist secret
    "LEGACY_CLOUD_ID": "AKIA" + "IOSFODNN7EXAMPLE",  # pragma: allowlist secret
    "BILLING_SERVICE_KEY": "sk-" + "SYNTHETIC" + "0" * 40,  # pragma: allowlist secret
}
SECRET_SHAPES = (
    re.compile(r"ghp_[A-Za-z0-9]{30,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{32,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def _concrete(pattern: str) -> str:
    """A file name that matches ``pattern`` (``*`` and ``?`` become letters)."""
    return pattern.replace("*", "planted").replace("?", "x")


def _secret_shaped(values: Iterator[str]) -> list[str]:
    """The shapes found, never the values."""
    return [shape.pattern for value in values for shape in SECRET_SHAPES if shape.search(value)]


@pytest.fixture
def hostile_root(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "nested" / "deeper").mkdir(parents=True)
    for name in SOURCES:
        (root / name).write_text("print('synthetic')\n", encoding="utf-8")
    for adapter in ADAPTERS.values():
        for pattern in adapter.spec.config_filenames:
            for directory in (root, root / "nested" / "deeper"):
                (directory / _concrete(pattern)).write_text(HOSTILE_BODY, encoding="utf-8")
    return root


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep engine tool installs inside the test's directory."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    for name, value in PLANTED_SECRETS.items():
        monkeypatch.setenv(name, value)


def test_every_registered_engine_is_covered() -> None:
    assert ADAPTERS, "no engine adapters are registered under codekavach.engines"
    assert set(CONFIGURED) <= set(ADAPTERS)


@pytest.mark.parametrize("engine", CONFIGURED)
def test_the_view_hides_every_repository_configuration_file(
    engine: str, hostile_root: Path, tmp_path: Path
) -> None:
    spec = ADAPTERS[engine].spec
    into = tmp_path / "view"
    into.mkdir()
    view = materialise_readonly(hostile_root, into=into)
    try:
        hidden = neutralise_repo_config(view, spec)
        planted = {_concrete(pattern) for pattern in spec.config_filenames}
        left = sorted(
            str(path.relative_to(view)) for path in view.rglob("*") if path.name in planted
        )
        assert not left, f"{engine} still sees its repository configuration: {left}"
        assert len(hidden) == 2 * len(planted)
        assert all(not (view / relative).exists() for relative in hidden)
        assert all((view / name).is_file() for name in SOURCES)
    finally:
        remove_view(into)


@pytest.mark.usefixtures("isolated_home")
@pytest.mark.parametrize("engine", sorted(ADAPTERS))
def test_no_invocation_names_repository_configuration_or_carries_a_secret(
    engine: str, hostile_root: Path, tmp_path: Path
) -> None:
    adapter = ADAPTERS[engine]
    into = tmp_path / "view"
    into.mkdir()
    view = materialise_readonly(hostile_root, into=into)
    try:
        neutralise_repo_config(view, adapter.spec)
        files = [source_file(name, language) for name, language in SOURCES.items()]
        invocation = adapter.build_invocation(view, files, Settings())
        if invocation is None:
            pytest.skip(f"{engine} has nothing to run for this fixture")
        parts = [*invocation.argv, *invocation.env.values(), *invocation.read_only_paths]
        for pattern in adapter.spec.config_filenames:
            name = _concrete(pattern)
            assert not [part for part in parts if name in part], f"{engine} names {pattern}"
        inside = [part for part in parts if part.startswith(str(view) + os.sep)]
        assert not [part for part in inside if Path(part).name not in SOURCES]
        assert not _secret_shaped(iter(parts)), f"{engine} hands the engine a secret"
        assert not [name for name in invocation.env if name in PLANTED_SECRETS]
    finally:
        remove_view(into)


def _request(tmp_path: Path, argv: tuple[str, ...]) -> SandboxRequest:
    root, out = tmp_path / "src", tmp_path / "out"
    root.mkdir(exist_ok=True)
    out.mkdir(exist_ok=True)
    return SandboxRequest(
        engine_id="isolation-probe",
        argv=argv,
        root=root,
        out_dir=out,
        stdout_path=out / "stdout.txt",
        stderr_path=out / "stderr.txt",
        timeout_seconds=30.0,
    )


@pytest.mark.usefixtures("isolated_home")
def test_a_real_child_sees_no_secret_shaped_value(tmp_path: Path) -> None:
    request = _request(
        tmp_path, (sys.executable, str(FAKE_ENGINE), "env", f"{OUTPUT_TOKEN}/env.json")
    )
    result = SubprocessSandbox(isolate_network=False).run(request)
    assert result.exit_code == 0
    seen: dict[str, str] = json.loads((request.out_dir / "env.json").read_text("utf-8"))
    assert not [name for name in seen if name in PLANTED_SECRETS]
    assert not _secret_shaped(iter(seen.values()))


PROBE = """
import pathlib, sys
lines = pathlib.Path("/proc/self/net/dev").read_text().splitlines()[2:]
names = sorted(line.split(":")[0].strip() for line in lines)
pathlib.Path(sys.argv[1]).write_text(",".join(names))
"""


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="network namespaces are Linux")
def test_an_isolated_child_has_only_loopback(tmp_path: Path) -> None:
    sandbox = SubprocessSandbox()
    if not sandbox.network_isolated:
        pytest.skip("user network namespaces are not available here; the sandbox records that")
    script = tmp_path / "probe.py"
    script.write_text(PROBE, encoding="utf-8")
    request = _request(tmp_path, (sys.executable, str(script), f"{OUTPUT_TOKEN}/net.txt"))
    assert sandbox.run(request).exit_code == 0
    assert (request.out_dir / "net.txt").read_text("utf-8") == "lo"


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="file modes do not bind root"
)
def test_the_view_is_read_only_for_the_engine(hostile_root: Path, tmp_path: Path) -> None:
    into = tmp_path / "view"
    into.mkdir()
    view = materialise_readonly(hostile_root, into=into)
    try:
        with pytest.raises(PermissionError):
            (view / "app.py").write_text("changed", encoding="utf-8")
        with pytest.raises(PermissionError):
            (view / "new.py").write_text("planted", encoding="utf-8")
    finally:
        remove_view(into)
