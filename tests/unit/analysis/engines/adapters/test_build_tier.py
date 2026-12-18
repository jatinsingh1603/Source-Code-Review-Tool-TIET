"""Build-tier engines and the Go degraded mode (E15, #228): discovery, the build gate, notes."""

from pathlib import Path

import pytest

from codekavach.analysis.engines.adapters._build_inputs import (
    build_allowed,
    find_bytecode_roots,
    find_project_files,
)
from codekavach.analysis.engines.adapters.dotnet_analysers import DotnetAnalysersAdapter
from codekavach.analysis.engines.adapters.gosec import (
    DEGRADED_KEY,
    NO_MODULE_GRAPH,
    GosecAdapter,
    module_graph_failed,
)
from codekavach.analysis.engines.adapters.pmd import PmdAdapter
from codekavach.analysis.engines.adapters.security_code_scan import SecurityCodeScanAdapter
from codekavach.analysis.engines.adapters.spotbugs import SpotbugsAdapter
from codekavach.analysis.engines.base import BuildTier, EngineAdapter, EngineRun
from codekavach.analysis.engines.manifest import licence_inventory, load_manifest
from codekavach.analysis.engines.scheduler import _skip_note
from codekavach.config import Settings
from tests.support.engines import tree_files

FIXTURES = Path(__file__).resolve().parents[4] / "fixtures" / "engines"
BUILD_TIER: list[EngineAdapter] = [
    SpotbugsAdapter(),
    DotnetAnalysersAdapter(),
    SecurityCodeScanAdapter(),
]
ALLOW = Settings.model_validate({"engines": {"allow_build": True}})
# Words that would start a build or a package restore in an argument vector.
BUILD_WORDS = {"build", "restore", "msbuild", "mvn", "gradle", "gradlew", "compile", "package"}


def _write(path: Path, text: str = "x\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _build_project(root: Path) -> None:
    """A tree with every kind of project file and compiled output the adapters look for."""
    _write(root / "pom.xml", "<project/>\n")
    _write(root / "build.gradle", "plugins {}\n")
    _write(root / "src" / "A.java", "class A {}\n")
    _write(root / "target" / "classes" / "A.class")
    _write(root / "Ledger" / "Ledger.csproj", "<Project/>\n")
    _write(root / "Ledger" / "obj" / "project.assets.json", "{}\n")
    _write(root / "Ledger" / "Statements.cs", "class S {}\n")


def test_the_build_setting_is_off_unless_switched_on() -> None:
    assert build_allowed(Settings()) is False
    assert build_allowed(ALLOW) is True


@pytest.mark.parametrize("adapter", BUILD_TIER, ids=lambda a: a.spec.id)
def test_no_build_tier_engine_is_planned_while_builds_are_off(
    adapter: EngineAdapter, tmp_path: Path
) -> None:
    _build_project(tmp_path)
    files = tree_files(tmp_path)
    assert adapter.spec.tier is BuildTier.BUILD
    assert adapter.build_invocation(tmp_path, files, Settings()) is None
    note = _skip_note(adapter, tmp_path, files, Settings())
    assert note is not None
    assert "engines.allow_build is off" in note
    invocation = adapter.build_invocation(tmp_path, files, ALLOW)
    assert invocation is not None, "the same tree is planned once builds are allowed"


@pytest.mark.parametrize("adapter", BUILD_TIER, ids=lambda a: a.spec.id)
def test_a_build_command_never_appears_while_builds_are_off(
    adapter: EngineAdapter, tmp_path: Path
) -> None:
    _build_project(tmp_path)
    invocation = adapter.build_invocation(tmp_path, tree_files(tmp_path), Settings())
    argv = [] if invocation is None else [part.lower() for part in invocation.argv]
    assert not BUILD_WORDS & set(argv)


def test_bytecode_roots_cover_maven_gradle_and_ide_layouts(tmp_path: Path) -> None:
    _write(tmp_path / "svc" / "target" / "classes" / "a" / "A.class")
    _write(tmp_path / "app" / "build" / "classes" / "java" / "main" / "B.class")
    _write(tmp_path / "out" / "production" / "core" / "C.class")
    _write(tmp_path / "lib" / "dep.jar")
    _write(tmp_path / "dist" / "web.war")
    _write(tmp_path / "empty" / "target" / "classes" / "README")
    found = [path.as_posix() for path in find_bytecode_roots(tmp_path)]
    assert found == [
        "app/build/classes/java/main",
        "dist/web.war",
        "lib/dep.jar",
        "out/production/core",
        "svc/target/classes",
    ]


def test_a_tree_without_bytecode_has_no_roots(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.java", "class A {}\n")
    _write(tmp_path / "node_modules" / "x" / "target" / "classes" / "X.class")
    assert find_bytecode_roots(tmp_path) == []


def test_discovery_does_not_follow_a_symbolic_link_out_of_the_tree(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside / "target" / "classes" / "Leak.class")
    root = tmp_path / "root"
    _write(root / "src" / "A.java", "class A {}\n")
    (root / "linked").symlink_to(outside, target_is_directory=True)
    assert find_bytecode_roots(root) == []


def test_project_files_are_found(tmp_path: Path) -> None:
    for name in ("pom.xml", "settings.gradle.kts", "Vault/Vault.csproj", "All.sln", "a.txt"):
        _write(tmp_path / name)
    found = [path.as_posix() for path in find_project_files(tmp_path)]
    assert found == ["All.sln", "Vault/Vault.csproj", "pom.xml", "settings.gradle.kts"]


def test_spotbugs_without_bytecode_plans_nothing_and_names_the_languages(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.java", "class A {}\n")
    files = tree_files(tmp_path)
    adapter = SpotbugsAdapter()
    assert adapter.build_invocation(tmp_path, files, ALLOW) is None
    note = _skip_note(adapter, tmp_path, files, ALLOW)
    assert note is not None
    assert "no compiled classes or archives" in note
    assert "java" in note
    assert "kotlin" in note


def test_spotbugs_puts_dependency_archives_on_the_auxiliary_classpath(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.java", "class A {}\n")
    _write(tmp_path / "target" / "classes" / "A.class")
    _write(tmp_path / "lib" / "dep.jar")
    invocation = SpotbugsAdapter().build_invocation(tmp_path, tree_files(tmp_path), ALLOW)
    assert invocation is not None
    argv = list(invocation.argv)
    assert argv[argv.index("-auxclasspath") + 1] == "lib/dep.jar"
    assert argv[-1] == "target/classes"


def test_an_unrestored_dotnet_project_is_explained_not_built(tmp_path: Path) -> None:
    _write(tmp_path / "Ledger" / "Ledger.csproj", "<Project/>\n")
    _write(tmp_path / "Ledger" / "Statements.cs", "class S {}\n")
    files = tree_files(tmp_path)
    adapter = DotnetAnalysersAdapter()
    assert adapter.build_invocation(tmp_path, files, ALLOW) is None
    note = _skip_note(adapter, tmp_path, files, ALLOW)
    assert note is not None
    assert "not restored" in note
    assert "dotnet restore" in note


def test_security_code_scan_is_marked_as_not_current() -> None:
    entry = load_manifest()["security-code-scan"]
    assert entry.unmaintained_since == "2022"
    specs = [SecurityCodeScanAdapter().spec, PmdAdapter().spec]
    rows = {row.engine: row for row in licence_inventory(specs)}
    assert "must not be presented as a current tool" in rows["security-code-scan"].stale_notice
    assert rows["pmd"].stale_notice == ""
    assert SecurityCodeScanAdapter().spec.default_enabled is False


def _gosec_run(tmp_path: Path, stderr: bytes) -> EngineRun:
    errors = tmp_path / "stderr.txt"
    errors.write_bytes(stderr)
    return EngineRun(
        engine="gosec",
        version="2.22.0",
        exit_code=0,
        duration_seconds=0.0,
        status="ok",
        output_path=FIXTURES / "gosec" / "basic" / "output.sarif",
        stderr_path=errors,
    )


def test_gosec_marks_its_candidates_when_the_module_graph_failed(tmp_path: Path) -> None:
    stderr = (
        b"[gosec] Golang errors in file: [vendored_widget.go]\n"
        b"  no required module provides package\n"
    )
    found = GosecAdapter().parse(
        _gosec_run(tmp_path, stderr), FIXTURES / "gosec" / "basic" / "tree"
    )
    assert found
    for candidate in found:
        assert (DEGRADED_KEY, NO_MODULE_GRAPH) in candidate.properties
        assert b"vendored_widget" not in candidate.model_dump_json().encode()


def test_gosec_with_a_loaded_module_graph_is_not_marked(tmp_path: Path) -> None:
    found = GosecAdapter().parse(_gosec_run(tmp_path, b""), FIXTURES / "gosec" / "basic" / "tree")
    assert found
    assert all(key != DEGRADED_KEY for candidate in found for key, _ in candidate.properties)


def test_only_the_end_of_stderr_is_read(tmp_path: Path) -> None:
    stderr = tmp_path / "stderr.txt"
    stderr.write_bytes(b"dial tcp: lookup proxy.golang.org\n" + b"." * (300 * 1024))
    assert module_graph_failed(stderr) is False
    assert module_graph_failed(None) is False
    assert module_graph_failed(tmp_path / "missing.txt") is False
