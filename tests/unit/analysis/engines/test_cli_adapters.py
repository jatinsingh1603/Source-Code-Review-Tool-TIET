"""The command-line engine family of E15: planning rules, the cppcheck conversion, absence."""

import json
import sys
from pathlib import Path

import pytest

from codekavach.analysis.engines.adapters.brakeman import BrakemanAdapter
from codekavach.analysis.engines.adapters.clang_sa import ClangSaAdapter
from codekavach.analysis.engines.adapters.clang_tidy import ClangTidyAdapter
from codekavach.analysis.engines.adapters.cppcheck import CppcheckAdapter, report_to_sarif
from codekavach.analysis.engines.adapters.detekt import DetektAdapter
from codekavach.analysis.engines.adapters.devskim import DevskimAdapter
from codekavach.analysis.engines.adapters.flawfinder import FlawfinderAdapter
from codekavach.analysis.engines.adapters.gosec import GosecAdapter
from codekavach.analysis.engines.adapters.mobsfscan import MobsfscanAdapter
from codekavach.analysis.engines.adapters.njsscan import NjsscanAdapter
from codekavach.analysis.engines.adapters.pmd import PmdAdapter
from codekavach.analysis.engines.adapters.psalm import PsalmAdapter
from codekavach.analysis.engines.adapters.rubocop_security import CONFIG_FILE as RUBOCOP_CONFIG
from codekavach.analysis.engines.adapters.rubocop_security import RubocopSecurityAdapter
from codekavach.analysis.engines.adapters.security_code_scan import SecurityCodeScanAdapter
from codekavach.analysis.engines.adapters.semgrep_ce import SemgrepCeAdapter
from codekavach.analysis.engines.adapters.spotbugs import SpotbugsAdapter
from codekavach.analysis.engines.base import EngineAdapter
from codekavach.analysis.engines.manifest import load_manifest
from codekavach.analysis.engines.sarif.errors import SarifFormatError
from codekavach.analysis.engines.worktree import (
    neutralise_repo_config,
    neutralise_silencers,
    obeyed_silencers,
)
from codekavach.config import Settings
from codekavach.core.models import Language
from tests.support.engines import tree_files

ADAPTERS: list[EngineAdapter] = [
    GosecAdapter(),
    FlawfinderAdapter(),
    CppcheckAdapter(),
    DetektAdapter(),
    PsalmAdapter(),
    BrakemanAdapter(),
    SemgrepCeAdapter(),
    NjsscanAdapter(),
    DevskimAdapter(),
]
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "engines"


@pytest.mark.parametrize("adapter", ADAPTERS, ids=lambda a: a.spec.id)
def test_an_absent_engine_is_reported_not_raised(
    adapter: EngineAdapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", "")
    probe = adapter.probe(Settings())
    assert not probe.available
    assert adapter.install_hint()


@pytest.mark.parametrize("adapter", ADAPTERS, ids=lambda a: a.spec.id)
def test_no_run_is_planned_without_a_file_in_its_languages(adapter: EngineAdapter) -> None:
    assert adapter.build_invocation(Path(), [], Settings()) is None
    assert not adapter.applies_to([Language.SQL], [])


def test_psalm_is_not_planned_without_its_configuration() -> None:
    tree = FIXTURES / "psalm-taint" / "basic" / "tree"
    assert PsalmAdapter().build_invocation(tree, tree_files(tree), Settings()) is not None
    bare = FIXTURES / "brakeman" / "basic" / "tree"  # Ruby only
    assert PsalmAdapter().build_invocation(bare, tree_files(bare), Settings()) is None


def test_psalm_needs_psalm_xml_and_autoload(tmp_path: Path) -> None:
    (tmp_path / "a.php").write_text("<?php\n", encoding="utf-8")
    files = tree_files(tmp_path)
    assert PsalmAdapter().build_invocation(tmp_path, files, Settings()) is None
    (tmp_path / "psalm.xml").write_text("<psalm/>", encoding="utf-8")
    assert PsalmAdapter().build_invocation(tmp_path, files, Settings()) is None
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "autoload.php").write_text("<?php\n", encoding="utf-8")
    assert PsalmAdapter().build_invocation(tmp_path, files, Settings()) is not None


def test_brakeman_needs_a_rails_application(tmp_path: Path) -> None:
    (tmp_path / "a.rb").write_text("puts 1\n", encoding="utf-8")
    files = tree_files(tmp_path)
    assert BrakemanAdapter().build_invocation(tmp_path, files, Settings()) is None
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "application.rb").write_text("module A; end\n", encoding="utf-8")
    assert (
        BrakemanAdapter().build_invocation(tmp_path, tree_files(tmp_path), Settings()) is not None
    )


def test_semgrep_ce_is_not_planned_without_rule_paths(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    files = tree_files(tmp_path)
    assert SemgrepCeAdapter().build_invocation(tmp_path, files, Settings()) is None
    settings = Settings.model_validate({"engines": {"rule_paths": [str(tmp_path / "rules")]}})
    invocation = SemgrepCeAdapter().build_invocation(tmp_path, files, settings)
    assert invocation is not None
    assert "--metrics=off" in invocation.argv
    assert str(tmp_path / "rules") in invocation.argv


def test_cppcheck_xml_becomes_sarif() -> None:
    raw = (FIXTURES / "cppcheck" / "basic" / "output.xml").read_bytes()
    log = json.loads(report_to_sarif(raw))
    results = log["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["bufferAccessOutOfBounds", "uninitvar"]
    assert results[0]["properties"]["cwe"] == 788


@pytest.mark.parametrize(
    "raw",
    [
        b"not xml",
        b"<!DOCTYPE x [<!ENTITY a 'b'>]><results><errors/></results>",
        b"<other/>",
    ],
)
def test_cppcheck_rejects_a_bad_report(raw: bytes) -> None:
    with pytest.raises(SarifFormatError):
        report_to_sarif(raw)


@pytest.mark.parametrize(
    ("adapter", "argv"),
    [
        (
            SemgrepCeAdapter(),
            ["semgrep", "scan", "--sarif", "--output={output_dir}/semgrep.sarif", "--config",
             "<rules>", "--metrics=off", "--disable-version-check", "--quiet", "--no-git-ignore",
             "--disable-nosem", "--timeout=30", "."],
        ),
        (NjsscanAdapter(), ["njsscan", "--sarif", "-o", "{output_dir}/njsscan.sarif", "."]),
        (
            MobsfscanAdapter(),
            ["mobsfscan", "--type", "android", "--sarif", "-o", "{output_dir}/mobsfscan.sarif",
             "-mp", "thread", "."],
        ),
        (
            PmdAdapter(),
            ["pmd", "check", "--rulesets", "category/java/security.xml", "--format", "sarif",
             "--report-file", "{output_dir}/pmd.sarif", "--relativize-paths-with", ".",
             "--no-cache", "--no-progress", "--no-fail-on-violation", "--dir", "."],
        ),
        (
            RubocopSecurityAdapter(),
            ["rubocop", "--config", str(RUBOCOP_CONFIG), "--only", "Security", "--force-exclusion",
             "--ignore-disable-comments", "--cache", "false", "--format", "json", "--out",
             "{output_dir}/rubocop.json", "."],
        ),
        (
            DevskimAdapter(),
            ["devskim", "analyze", "-f", "sarif", "-O", "{output_dir}/devskim.sarif",
             "--ignore-default-rules=false", "-E", "."],
        ),
    ],
    ids=["semgrep-ce", "njsscan", "mobsfscan", "pmd", "rubocop-security", "devskim"],
)  # fmt: skip
def test_the_argument_vector_names_no_registry_rules(
    adapter: EngineAdapter, argv: list[str], tmp_path: Path
) -> None:
    for name in ("a.py", "a.js", "a.cs", "A.java", "a.rb"):
        (tmp_path / name).write_text("x = 1\n", encoding="utf-8")
    rules = tmp_path / "rules"
    settings = Settings.model_validate({"engines": {"rule_paths": [str(rules)]}})
    invocation = adapter.build_invocation(tmp_path, tree_files(tmp_path), settings)
    assert invocation is not None
    assert [("<rules>" if a == str(rules) else a) for a in invocation.argv] == argv
    # A registry reference would be "auto", "p/<pack>", "r/<rule>" or a URL.
    assert not [a for a in invocation.argv if a == "auto" or a.startswith(("p/", "r/", "http"))]
    assert load_manifest()[adapter.spec.id].no_documented_opt_out, "the absence is recorded"


@pytest.mark.parametrize(
    "adapter",
    [
        SemgrepCeAdapter(),
        NjsscanAdapter(),
        MobsfscanAdapter(),
        RubocopSecurityAdapter(),
        DevskimAdapter(),
    ],
    ids=lambda a: a.spec.id,
)
def test_repository_configuration_of_the_engine_is_hidden(
    adapter: EngineAdapter, tmp_path: Path
) -> None:
    view = tmp_path / "run" / "view"
    (view / "src").mkdir(parents=True)
    (view / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    for name in adapter.spec.config_filenames:
        (view / "src" / name).write_text("disable: all\n", encoding="utf-8")
    hidden = neutralise_repo_config(view, adapter.spec)
    assert hidden == sorted(f"src/{name}" for name in adapter.spec.config_filenames)
    assert [p.name for p in (view / "src").iterdir()] == ["app.py"]


@pytest.mark.parametrize(
    ("adapter", "silenced", "seen"),
    [
        (NjsscanAdapter(), "eval(x) // njsscan-ignore: eval", "eval(x) // njsscan-ignor_: eval"),
        (NjsscanAdapter(), "eval(x) // nosemgrep", "eval(x) // nosemgre_"),
        (MobsfscanAdapter(), "log(x); // mobsf-ignore: log", "log(x); // mobsf-ignor_: log"),
        (PmdAdapter(), 'key("a"); // NOPMD', 'key("a"); // NOPM_'),
        (PmdAdapter(), '@SuppressWarnings("PMD")', '@SuppressWarning_("PMD")'),
        (DetektAdapter(), '@file:Suppress("all")', '@file:Suppres_("all")'),
        (DetektAdapter(), '@Suppress("UnsafeCast")', '@Suppres_("UnsafeCast")'),
        (ClangTidyAdapter(), "gets(b); // NOLINT(cert-*)", "gets(b); // NOLIN_(cert-*)"),
        (ClangTidyAdapter(), "// NOLINTNEXTLINE", "// NOLIN_NEXTLINE"),
        (ClangSaAdapter(), "[[clang::suppress]] f();", "[[clang::suppres_]] f();"),
        (PsalmAdapter(), "/** @psalm-suppress TaintedSql */", "/** _psalm-suppress TaintedSql */"),
        (DevskimAdapter(), "md5(x) // DevSkim: ignore DS1", "md5(x) // DevSkim: ignor_ DS1"),
        (
            SecurityCodeScanAdapter(),
            "#pragma warning disable SCS0002",
            "#pragma warning restore SCS0002",
        ),
        (
            SecurityCodeScanAdapter(),
            '[SuppressMessage("Security", "SCS0002")]',
            '[SuppressMessage("Security", "SC_0002")]',
        ),
    ],
    ids=lambda value: value.spec.id if hasattr(value, "spec") else None,
)
def test_the_code_cannot_tell_an_engine_to_leave_a_result_out(
    adapter: EngineAdapter, silenced: str, seen: str, tmp_path: Path
) -> None:
    source = tmp_path / "code.txt"
    source.write_bytes(f"first\r\n{silenced}\r\nlast\xff".encode("latin-1"))
    source.chmod(0o444)
    assert neutralise_silencers(tmp_path, [adapter.spec]) == 1
    assert source.read_bytes() == f"first\r\n{seen}\r\nlast\xff".encode("latin-1")
    assert len(silenced) == len(seen), "every position stays what it is"
    assert not source.stat().st_mode & 0o222 or sys.platform == "win32"


@pytest.mark.parametrize(
    ("adapter", "text", "obeyed"),
    [
        (SpotbugsAdapter(), b'@SuppressFBWarnings("SQL")', True),
        (SpotbugsAdapter(), b"\xca\xfe\x00Lx/annotations/SuppressFBWarnings;\x00", True),
        (SpotbugsAdapter(), b'@SuppressWarnings("unchecked")', False),
        (SecurityCodeScanAdapter(), b"#pragma warning disable\r\nx();", True),
        (SecurityCodeScanAdapter(), b"# pragma warning disable // for now", True),
        (SecurityCodeScanAdapter(), b"#pragma warning disable CS1591\n", False),
    ],
)
def test_what_an_engine_still_obeys_is_noticed(
    adapter: EngineAdapter, text: bytes, obeyed: bool, tmp_path: Path
) -> None:
    (tmp_path / "code.bin").write_bytes(text)
    found = obeyed_silencers(tmp_path, [adapter.spec, GosecAdapter().spec])
    assert found == ({adapter.spec.id} if obeyed else set())


def test_gosec_reports_what_a_comment_or_a_header_would_hide(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module x\n", encoding="utf-8")
    (tmp_path / "a.go").write_text("package x\n", encoding="utf-8")
    invocation = GosecAdapter().build_invocation(tmp_path, tree_files(tmp_path), Settings())
    assert invocation is not None
    assert "-nosec" in invocation.argv
    assert "-exclude-generated" not in invocation.argv


def test_a_configuration_directory_is_hidden_with_its_contents(tmp_path: Path) -> None:
    view = tmp_path / "run" / "view"
    (view / ".semgrep").mkdir(parents=True)
    (view / ".semgrep" / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    assert neutralise_repo_config(view, SemgrepCeAdapter().spec) == [".semgrep"]
    assert not (view / ".semgrep").exists()
