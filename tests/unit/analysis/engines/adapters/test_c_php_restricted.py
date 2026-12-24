"""The C, C++, PHP, graph and restricted engines of E15-03 without any engine installed."""

import json
from pathlib import Path
from typing import Any

import pytest

from codekavach.analysis.engines.adapters import external_sarif
from codekavach.analysis.engines.adapters._compile_db import (
    NO_DATABASE_REASON,
    check_database,
    database_for,
    find_database,
)
from codekavach.analysis.engines.adapters.clang_sa import ClangSaAdapter
from codekavach.analysis.engines.adapters.clang_tidy import ClangTidyAdapter
from codekavach.analysis.engines.adapters.codeql_sarif import CodeqlSarifAdapter
from codekavach.analysis.engines.adapters.cppcheck import report_to_sarif
from codekavach.analysis.engines.adapters.external_sarif import (
    ExternalFile,
    ExternalSarifAdapter,
    ExternalSarifRejectedError,
    configured_files,
    ingest_external,
)
from codekavach.analysis.engines.adapters.joern import JoernAdapter
from codekavach.analysis.engines.adapters.progpilot import ProgpilotAdapter
from codekavach.analysis.engines.adapters.progpilot import flows_to_sarif as progpilot_to_sarif
from codekavach.analysis.engines.adapters.psalm import PsalmAdapter
from codekavach.analysis.engines.base import ROOT_TOKEN, DistributionMode, EngineRun
from codekavach.analysis.engines.errors import (
    LICENCE_ATTESTATION_SENTENCE,
    EngineLicenceBlocked,
    attestation_sentence,
)
from codekavach.analysis.engines.manifest import licence_inventory, load_manifest
from codekavach.analysis.engines.registry import EngineRegistry
from codekavach.analysis.engines.sarif.errors import SarifFormatError
from codekavach.config import Settings
from codekavach.core.models import Language
from tests.support.engines import tree_files

NEW = ("clang-tidy", "clang-sa", "progpilot", "joern", "external-sarif", "codeql")


def settings(**engines: Any) -> Settings:
    return Settings.model_validate({"engines": engines})


# --- manifest and inventory ----------------------------------------------------------------------


def test_every_engine_of_the_group_has_a_manifest_row_and_an_inventory_row() -> None:
    from importlib.metadata import entry_points  # noqa: PLC0415

    adapters = {e.name: e.load()() for e in entry_points(group="codekavach.engines")}
    manifest = load_manifest()
    inventory = {row.engine: row for row in licence_inventory([a.spec for a in adapters.values()])}
    for engine_id in (*NEW, "cppcheck", "flawfinder", "psalm-taint", "brakeman"):
        assert engine_id in manifest, engine_id
        assert inventory[engine_id].spdx_licence == manifest[engine_id].spdx_licence
        assert inventory[engine_id].hosted_allowed == manifest[engine_id].hosted_allowed


@pytest.mark.parametrize("engine_id", ["brakeman", "codeql"])
def test_the_restricted_engines_are_neither_hosted_nor_cleared_for_proprietary_code(
    engine_id: str,
) -> None:
    row = load_manifest()[engine_id]
    assert row.hosted_allowed is False
    assert row.scans_proprietary_code is False
    assert row.distribution is not DistributionMode.BUNDLED


# --- the attestation gate ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("adapter", "language"),
    [(CodeqlSarifAdapter(), Language.PYTHON), (None, Language.RUBY)],
    ids=["codeql", "brakeman"],
)
def test_enabling_a_restricted_engine_without_attestation_names_its_own_sentence(
    adapter: Any, language: Language
) -> None:
    from codekavach.analysis.engines.adapters.brakeman import BrakemanAdapter  # noqa: PLC0415

    found = adapter or BrakemanAdapter()
    registry = EngineRegistry()
    registry.register(found)
    engine_id = found.spec.id
    sentence = attestation_sentence(engine_id)
    assert sentence != LICENCE_ATTESTATION_SENTENCE
    with pytest.raises(EngineLicenceBlocked) as raised:
        registry.resolve_enabled(settings(enabled=[engine_id]), [language])
    assert sentence in str(raised.value)
    assert f"engines.options.{engine_id}.options.licence_attestation" in str(raised.value)
    attested = settings(
        enabled=[engine_id], options={engine_id: {"options": {"licence_attestation": True}}}
    )
    assert [a.spec.id for a in registry.resolve_enabled(attested, [language])] == [engine_id]


def test_an_engine_with_no_sentence_of_its_own_gets_the_generic_one() -> None:
    assert attestation_sentence("no-such-engine") == LICENCE_ATTESTATION_SENTENCE


def test_the_report_row_of_a_restricted_engine_records_the_attestation() -> None:
    from codekavach.report.model.build import _engine_record  # noqa: PLC0415

    row = _engine_record("codeql", "2.20.0")
    assert "enabled by the client under their own licence" in row.role
    assert attestation_sentence("codeql") in row.role
    assert row.distribution_mode == "evaluation_only"
    plain = _engine_record("cppcheck", "2.13")
    assert plain.role == "Detection engine" and plain.licence == "GPL-3.0-or-later"
    assert _engine_record("external-sarif.semgrep", "n/a").distribution_mode == "bundled"
    assert _engine_record("unknown-engine", "1").licence == ""


def test_doctor_shows_the_attestation_sentence_set_or_missing() -> None:
    from codekavach.cli.doctor import CheckStatus  # noqa: PLC0415
    from codekavach.cli.doctor_checks import _attestation_gate  # noqa: PLC0415

    adapter = CodeqlSarifAdapter()
    missing = _attestation_gate(settings(enabled=["codeql"]), "codeql", adapter)
    assert missing is not None and missing.status is CheckStatus.WARN
    assert missing.remediation is not None
    assert attestation_sentence("codeql") in missing.remediation
    attested = settings(options={"codeql": {"options": {"licence_attestation": "yes"}}})
    shown = _attestation_gate(attested, "codeql", adapter)
    assert shown is not None and shown.status is CheckStatus.PASS
    assert shown.details["attestation"] == attestation_sentence("codeql")
    assert _attestation_gate(Settings(), "cppcheck", ClangTidyAdapter()) is None


# --- compile databases ---------------------------------------------------------------------------


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "scan"
    (root / "src").mkdir(parents=True)
    (root / "include").mkdir()
    (root / "src" / "copy.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    (root / "src" / "other.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
    return root


def _db(root: Path, entries: list[Any], where: str = "build") -> Path:
    path = root / where / "compile_commands.json" if where else root / "compile_commands.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entries), encoding="utf-8")
    return path


CHECKOUT = "/home/dev/bank-switch"


def test_a_database_is_found_at_the_root_under_build_or_where_configured(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    assert find_database(root, None) is None
    built = _db(root, [], "build")
    assert find_database(root, None) == built.resolve()
    top = _db(root, [], "")
    assert find_database(root, None) == top.resolve()
    custom = _db(root, [], "tools/cdb")
    assert find_database(root, "tools/cdb") == custom.resolve()
    outside = _db(tmp_path / "elsewhere", [], "")
    assert find_database(root, str(outside)) is None


def test_entries_outside_the_root_and_plugin_loaders_are_dropped(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    path = _db(
        root,
        [
            {
                "directory": f"{CHECKOUT}/build",
                "arguments": ["cc", "-I../include", "-DMODE=1", "-std=c11", "-c", "../src/copy.c"],
                "file": "../src/copy.c",
            },
            {"directory": "/etc", "arguments": ["cc", "-c", "passwd"], "file": "/etc/passwd"},
            {
                "directory": CHECKOUT,
                "arguments": ["cc", "-fplugin=/tmp/evil.so", "-c", "src/other.c"],
                "file": "src/other.c",
            },
            {
                "directory": CHECKOUT,
                "arguments": ["cc", "-I/usr/include/openssl", "-I", "/opt/x", "-c", "src/other.c"],
                "file": "src/other.c",
            },
            "not an object",
        ],
    )
    checked = check_database(root, path)
    assert checked is not None
    assert checked.files == ("src/copy.c", "src/other.c")
    assert checked.dropped == 3
    assert checked.flags == (f"-I{ROOT_TOKEN}/include", "-DMODE=1", "-std=c11")


def test_the_shell_quoted_command_form_is_inspected_and_never_run(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    marker = tmp_path / "ran"
    path = _db(
        root,
        [
            {
                "directory": CHECKOUT,
                "command": f"cc -I include '-DNAME=\"a b\"' -c src/copy.c; touch {marker}",
                "file": "src/copy.c",
            }
        ],
    )
    checked = check_database(root, path)
    assert checked is not None
    assert checked.files == ("src/copy.c",)
    assert f"-I{ROOT_TOKEN}/include" in checked.flags
    assert '-DNAME="a b"' in checked.flags
    assert not marker.exists()


@pytest.mark.parametrize("content", ["{}", "not json", "[" * 5000])
def test_a_database_that_is_not_a_list_is_ignored(tmp_path: Path, content: str) -> None:
    root = _tree(tmp_path)
    path = root / "compile_commands.json"
    path.write_text(content, encoding="utf-8")
    assert check_database(root, path) is None
    assert database_for(root, Settings(), "clang-tidy") is None


@pytest.mark.parametrize("adapter", [ClangTidyAdapter(), ClangSaAdapter()], ids=lambda a: a.spec.id)
def test_without_a_database_the_clang_engines_name_the_requirement(
    adapter: Any, tmp_path: Path
) -> None:
    root = _tree(tmp_path)
    allowed = settings(allow_build=True)
    note = adapter.skip_note(root, tree_files(root), allowed)
    assert note is not None and NO_DATABASE_REASON in note
    _db(
        root,
        [{"directory": CHECKOUT, "arguments": ["cc", "-c", "src/copy.c"], "file": "src/copy.c"}],
    )
    assert adapter.skip_note(root, tree_files(root), allowed) is None
    invocation = adapter.build_invocation(root, tree_files(root), allowed)
    assert invocation is not None
    assert f"{ROOT_TOKEN}/src/copy.c" in invocation.argv
    assert not any("plugin" in part for part in invocation.argv)


def test_the_clang_engines_need_the_build_tier_switch(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    note = ClangTidyAdapter().skip_note(root, tree_files(root), Settings())
    assert note is not None and "allow_build" in note


# --- cppcheck XML --------------------------------------------------------------------------------


def test_cppcheck_keeps_an_entry_without_a_cwe_and_every_location() -> None:
    raw = b"""<?xml version="1.0"?>
<results version="2"><cppcheck version="2.13"/><errors>
<error id="nullPointer" severity="error" msg="Null pointer">
<location file="a.c" line="7" column="3"/><location file="b.c" line="2"/></error>
<error id="noLocation" severity="style" msg="skipped"/>
</errors></results>"""
    results = json.loads(report_to_sarif(raw))["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["nullPointer"]
    assert "cwe" not in results[0]["properties"]
    assert results[0]["locations"][0]["physicalLocation"]["region"] == {
        "startLine": 7,
        "startColumn": 3,
    }
    related = results[0]["relatedLocations"]
    assert related[0]["physicalLocation"]["artifactLocation"]["uri"] == "b.c"


@pytest.mark.parametrize(
    "raw",
    [
        b"<results><notErrors/></results>",
        b"<results><errors><error id='x'>",
        b"<?xml version='1.0'?><!DOCTYPE r SYSTEM 'http://x'><results/>",
    ],
)
def test_cppcheck_refuses_an_incomplete_or_typed_report(raw: bytes) -> None:
    with pytest.raises(SarifFormatError):
        report_to_sarif(raw)


# --- PHP taint -----------------------------------------------------------------------------------


def _run(output: Path, engine: str = "psalm-taint") -> EngineRun:
    return EngineRun(
        engine=engine,
        version="1",
        exit_code=0,
        duration_seconds=0.0,
        status="ok",
        output_path=output,
    )


def _psalm_log(steps: list[tuple[int, str]]) -> dict[str, Any]:
    def loc(line: int) -> dict[str, Any]:
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": "index.php"},
                "region": {"startLine": line},
            }
        }

    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Psalm", "rules": [{"id": "TaintedSql"}]}},
                "results": [
                    {
                        "ruleId": "TaintedSql",
                        "level": "error",
                        "message": {"text": "Detected tainted SQL"},
                        "locations": [loc(3)],
                        "properties": {"cwe": "CWE-89"},
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {"location": {**loc(line), "message": {"text": note}}}
                                            for line, note in steps
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _php_tree(tmp_path: Path) -> Path:
    root = tmp_path / "php"
    root.mkdir()
    (root / "index.php").write_text(
        '<?php\n$id = $_GET["id"];\nmysqli_query($db, "SELECT * FROM t WHERE id=" . $id);\n',
        encoding="utf-8",
    )
    return root


def test_a_psalm_chain_becomes_a_taint_path(tmp_path: Path) -> None:
    root = _php_tree(tmp_path)
    out = tmp_path / "psalm.sarif"
    out.write_text(json.dumps(_psalm_log([(2, "$_GET"), (3, "mysqli_query")])), encoding="utf-8")
    [candidate] = PsalmAdapter().parse(_run(out), root)
    assert candidate.taint_path is not None
    assert [step.role.value for step in candidate.taint_path.steps] == ["source", "sink"]
    assert candidate.cwe == (89,)


def test_a_psalm_chain_that_cannot_be_a_taint_path_still_yields_the_finding(
    tmp_path: Path,
) -> None:
    root = _php_tree(tmp_path)
    out = tmp_path / "psalm.sarif"
    out.write_text(json.dumps(_psalm_log([(3, "mysqli_query")])), encoding="utf-8")
    [candidate] = PsalmAdapter().parse(_run(out), root)
    assert candidate.taint_path is None
    assert candidate.rule_id == "TaintedSql"


def test_progpilot_flows_become_sarif_code_flows() -> None:
    raw = json.dumps(
        [
            {
                "source_name": ["$term"],
                "source_line": [3],
                "source_column": [1],
                "source_file": ["search.php"],
                "sink_name": "mysqli_query",
                "sink_line": 5,
                "sink_column": 11,
                "sink_file": "search.php",
                "vuln_name": "sql_injection",
                "vuln_cwe": "CWE_89",
                "vuln_id": "a1",
            },
            {"vuln_name": "no_sink"},
        ]
    ).encode()
    [result] = json.loads(progpilot_to_sarif(raw))["runs"][0]["results"]
    assert result["ruleId"].endswith("sql_injection")
    assert result["properties"]["cwe"] == 89
    steps = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [s["location"]["physicalLocation"]["region"]["startLine"] for s in steps] == [3, 5]


@pytest.mark.parametrize("raw", [b"not json", b"{}", b"[" * 3000])
def test_a_malformed_progpilot_report_raises(raw: bytes) -> None:
    with pytest.raises(SarifFormatError):
        progpilot_to_sarif(raw)


# --- off by default ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "adapter",
    [ProgpilotAdapter(), JoernAdapter(), CodeqlSarifAdapter()],
    ids=lambda a: a.spec.id,
)
def test_the_optional_engines_are_off_by_default(adapter: Any) -> None:
    registry = EngineRegistry()
    registry.register(adapter)
    languages = [Language.PHP, Language.C, Language.PYTHON]
    assert registry.resolve(Settings(), languages).adapters == ()


def test_joern_declares_a_long_timeout_and_a_heavy_weight() -> None:
    row = load_manifest()["joern"]
    assert row.timeout_seconds is not None and row.timeout_seconds >= 1800
    assert row.weight is not None and row.weight >= 4


# --- external SARIF ------------------------------------------------------------------------------


def _sarif(uri: str) -> bytes:
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "anything-at-all"}},
                    "results": [
                        {
                            "ruleId": "r1",
                            "message": {"text": "m"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": uri},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    ).encode()


def _ext_tree(tmp_path: Path) -> Path:
    root = tmp_path / "scan"
    (root / "app").mkdir(parents=True)
    (root / "app" / "views.py").write_text("x = 1\n", encoding="utf-8")
    return root


def _ext_settings(root: Path, paths: str, sub_id: str | None = "semgrep") -> Settings:
    options: dict[str, Any] = {"paths": paths}
    if sub_id is not None:
        options["sub_id"] = sub_id
    return Settings.model_validate(
        {
            "engines": {"options": {"external-sarif": {"options": options}}},
            "reporting": {"output_dir": str(root.parent / "reports")},
        }
    )


def test_external_sarif_takes_files_from_the_root_or_the_reports_directory(
    tmp_path: Path,
) -> None:
    root = _ext_tree(tmp_path)
    (root / "client.sarif").write_bytes(_sarif("app/views.py"))
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "theirs.sarif").write_bytes(_sarif("app/views.py"))
    (tmp_path / "secret.sarif").write_bytes(_sarif("app/views.py"))
    config = _ext_settings(
        root, "client.sarif, theirs.sarif, ../secret.sarif, /etc/hosts, gone.sarif"
    )
    accepted, refused = configured_files(root, config)
    assert [f.name for f in accepted] == ["client.sarif", "theirs.sarif"]
    assert [r.name for r in refused] == ["secret.sarif", "hosts", "gone.sarif"]
    candidates, notes = ExternalSarifAdapter().ingest(root, config)
    assert len(candidates) == 2
    assert {c.engine for c in candidates} == {"external-sarif.semgrep"}
    assert all(("sarif.external_source", "client.sarif") in c.properties for c in candidates[:1])
    assert len(notes) == 3


@pytest.mark.parametrize(
    "uri", ["../outside.py", "/etc/passwd", "file:///etc/passwd", "https://x/y"]
)
def test_a_log_naming_a_file_outside_the_root_is_rejected_whole(tmp_path: Path, uri: str) -> None:
    root = _ext_tree(tmp_path)
    log = json.loads(_sarif("app/views.py"))
    log["runs"][0]["results"].append(json.loads(_sarif(uri))["runs"][0]["results"][0])
    file = root / "mixed.sarif"
    file.write_text(json.dumps(log), encoding="utf-8")
    with pytest.raises(ExternalSarifRejectedError):
        ingest_external(ExternalFile("mixed.sarif", file), root, engine_label="external-sarif.x")
    candidates, notes = ExternalSarifAdapter().ingest(root, _ext_settings(root, "mixed.sarif"))
    assert candidates == [] and len(notes) == 1 and "mixed.sarif" in notes[0]


def test_an_oversized_or_malformed_log_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _ext_tree(tmp_path)
    file = root / "client.sarif"
    file.write_bytes(_sarif("app/views.py"))
    monkeypatch.setattr(external_sarif, "MAX_EXTERNAL_BYTES", 10)
    with pytest.raises(ExternalSarifRejectedError):
        ingest_external(ExternalFile("client.sarif", file), root, engine_label="external-sarif.x")
    monkeypatch.undo()
    file.write_text('{"version": "2.1.0", "runs": "nope"}', encoding="utf-8")
    with pytest.raises(SarifFormatError):
        ingest_external(ExternalFile("client.sarif", file), root, engine_label="external-sarif.x")


def test_the_files_of_several_tools_keep_their_names(tmp_path: Path) -> None:
    root = _ext_tree(tmp_path)
    for name in ("a.sarif", "b.sarif", "c.sarif"):
        (root / name).write_bytes(_sarif("app/views.py"))
    adapter = ExternalSarifAdapter()
    named = _ext_settings(root, "semgrep=a.sarif, sonar=b.sarif", sub_id=None)
    assert adapter.probe(named).available
    found, notes = adapter.ingest(root, named)
    assert [c.engine for c in found] == ["external-sarif.semgrep", "external-sarif.sonar"]
    assert notes == []
    partly = _ext_settings(root, "sonar=b.sarif, c.sarif", sub_id=None)
    found, notes = adapter.ingest(root, partly)
    assert [c.engine for c in found] == ["external-sarif.sonar"]
    assert notes == ["no producing tool is named for c.sarif; it was not read"]


def test_a_result_about_a_file_or_line_this_source_does_not_have_is_left_out(
    tmp_path: Path,
) -> None:
    root = _ext_tree(tmp_path)
    log = json.loads(_sarif("app/views.py"))
    results = log["runs"][0]["results"]
    results.append(json.loads(_sarif("app/deleted.py"))["runs"][0]["results"][0])
    late = json.loads(_sarif("app/views.py"))["runs"][0]["results"][0]
    late["locations"][0]["physicalLocation"]["region"]["startLine"] = 99
    results.append(late)
    (root / "old.sarif").write_text(json.dumps(log), encoding="utf-8")
    found, notes = ExternalSarifAdapter().ingest(root, _ext_settings(root, "old.sarif"))
    assert [c.primary_location.path for c in found] == ["app/views.py"]
    assert len(notes) == 1 and "left out 2 result(s) about files" in notes[0]


def test_the_tool_name_in_the_file_is_never_the_engine(tmp_path: Path) -> None:
    root = _ext_tree(tmp_path)
    (root / "client.sarif").write_bytes(_sarif("app/views.py"))
    adapter = ExternalSarifAdapter()
    unnamed = _ext_settings(root, "client.sarif", sub_id=None)
    assert adapter.probe(unnamed).available is False
    assert adapter.ingest(root, unnamed)[0] == []
    bad = _ext_settings(root, "client.sarif", sub_id="Bad Name!")
    assert adapter.engine_label(bad) is None
    [candidate] = adapter.ingest(root, _ext_settings(root, "client.sarif"))[0]
    assert candidate.engine == "external-sarif.semgrep"


def test_codeql_reads_the_clients_log_and_never_runs_the_cli(tmp_path: Path) -> None:
    root = _ext_tree(tmp_path)
    (root / "codeql.sarif").write_bytes(_sarif("app/views.py"))
    adapter = CodeqlSarifAdapter()
    config = Settings.model_validate(
        {"engines": {"options": {"codeql": {"options": {"paths": "codeql.sarif"}}}}}
    )
    assert adapter.build_invocation(root, tree_files(root), config) is None
    [candidate] = adapter.ingest(root, config)[0]
    assert candidate.engine == "codeql"
    assert ("sarif.external_source", "codeql.sarif") in candidate.properties


# --- degrade -------------------------------------------------------------------------------------


def test_a_c_and_php_scan_degrades_when_the_graph_platform_is_absent(tmp_path: Path) -> None:
    from codekavach.analysis.engines.errors import CODE_UNAVAILABLE  # noqa: PLC0415
    from codekavach.analysis.engines.stage import AnalyseEnginesStage  # noqa: PLC0415
    from codekavach.core.models import Candidate  # noqa: PLC0415
    from codekavach.core.pipeline import keys  # noqa: PLC0415
    from tests.support.engines import (  # noqa: PLC0415
        StubSandbox,
        make_engine_context,
        source_file,
        stub_sandboxes,
    )

    registry = EngineRegistry()
    registry.register(JoernAdapter())
    registry.register(ProgpilotAdapter())
    ctx = make_engine_context(
        tmp_path,
        files=[source_file("copy.c", Language.C), source_file("search.php", Language.PHP)],
        engines={
            "enabled": ["joern", "progpilot"],
            "options": {
                "joern": {"executable": str(tmp_path / "no-joern")},
                "progpilot": {"executable": str(tmp_path / "no-progpilot")},
            },
        },
    )
    stage = AnalyseEnginesStage(
        registry, sandboxes=lambda _s: stub_sandboxes(StubSandbox()), discover_plugins=False
    )
    stage.run(ctx)
    failed = {(f.item_id, f.error_code) for f in ctx.item_failures.snapshot()}
    assert failed == {("joern", CODE_UNAVAILABLE), ("progpilot", CODE_UNAVAILABLE)}
    assert ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate).get("analyse-engines", []) == []
