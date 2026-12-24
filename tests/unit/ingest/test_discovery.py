"""``discover`` and ``build_inventory`` (E06-01)."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

import pytest

from codekavach.config.models.ingest import IngestSettings
from codekavach.config.models.root import Settings
from codekavach.core.models import Language, split_lines
from codekavach.core.store.written import RECORD, record_reports, written_reports
from codekavach.ingest.discovery import DiscoveryReport, build_inventory, discover
from codekavach.ingest.limits import (
    LimitExceededError,
    LimitKind,
    SkipReason,
    effective_ingest,
)
from codekavach.ingest.models import SourceFile
from tests.support.synthetic import make_hostile_tree, make_tree


def _settings(**ingest_overrides: object) -> Settings:
    return Settings(ingest=IngestSettings(**ingest_overrides))  # type: ignore[arg-type]


def test_discover_returns_sorted_source_files() -> None:
    root = make_tree({"b.py": "y = 2\n", "a.py": "x = 1\n"})
    files = discover(root, _settings())
    assert [f.path for f in files] == ["a.py", "b.py"]


def test_discover_excludes_node_modules_and_git_by_default() -> None:
    root = make_tree(
        {
            "app.py": "x = 1\n",
            "node_modules/pkg/index.js": "var x = 1;\n",
            ".git/config": "binary-ish",
        }
    )
    files = discover(root, _settings())
    assert [f.path for f in files] == ["app.py"]


def test_discover_skips_binary_files() -> None:
    root = make_tree({"a.py": "x = 1\n", "a.bin": b"\x00\x01\x02"})
    files = discover(root, _settings())
    assert [f.path for f in files] == ["a.py"]


def test_discover_skips_files_over_the_size_limit() -> None:
    root = make_tree({"small.py": "x = 1\n", "big.py": "y = 2\n"})
    files = discover(root, _settings(max_file_size_bytes=3))
    assert [f.path for f in files] == []


def test_discover_raises_limit_exceeded_for_too_many_files() -> None:
    root = make_tree({f"f{i}.py": "x = 1\n" for i in range(5)})
    with pytest.raises(LimitExceededError) as excinfo:
        discover(root, _settings(max_files=3))
    assert excinfo.value.kind == LimitKind.FILE_COUNT
    assert str(excinfo.value.budget) in str(excinfo.value)


def test_discover_raises_limit_exceeded_for_total_bytes() -> None:
    root = make_tree({f"f{i}.py": "x" * 100 + "\n" for i in range(5)})
    with pytest.raises(LimitExceededError) as excinfo:
        discover(root, _settings(max_total_bytes=50))
    assert excinfo.value.kind == LimitKind.TOTAL_BYTES


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a\nb\nc\n", 3),
        ("a\nb\nc", 3),
        ("a\r\nb\r\n", 2),
        ("a\rb\n", 1),  # a lone \r does not terminate a line
        ("", 0),
    ],
)
def test_line_count_matches_split_lines(text: str, expected: int) -> None:
    root = make_tree({"a.txt": text})
    files = discover(root, _settings())
    assert len(files) == 1  # even an empty file is a legitimate, discoverable file
    assert files[0].line_count == expected == len(split_lines(text))


def test_discover_is_deterministic_across_runs() -> None:
    root = make_tree({f"f{i}.py": f"x = {i}\n" for i in range(20)})
    first = discover(root, _settings())
    second = discover(root, _settings())
    assert [f.model_dump() for f in first] == [f.model_dump() for f in second]


def test_build_inventory_sorts_languages_by_descending_line_count() -> None:
    root = make_tree(
        {"a.py": "x = 1\ny = 2\n", "b.py": "z = 3\n", "c.go": "package c\n", "d.rb": "puts 1\n"}
    )
    files = discover(root, _settings())
    inventory = build_inventory(files)
    assert inventory.total_files == 4
    assert inventory.total_lines == 5
    # Python has the most lines; go and ruby tie on one line and fall back to enum value order.
    assert inventory.languages == (
        (Language.PYTHON, 3),
        (Language.GO, 1),
        (Language.RUBY, 1),
    )


def test_discover_classifies_each_file_from_its_name_and_content() -> None:
    root = make_tree({"app.ts": "let x = 1;\n", "tool": "#!/bin/bash\necho hi\n", "NOTES": "hi\n"})
    by_path = {f.path: f.language for f in discover(root, _settings())}
    assert by_path == {
        "NOTES": Language.UNKNOWN,
        "app.ts": Language.TYPESCRIPT,
        "tool": Language.SHELL,
    }


def test_discover_reports_each_candidate_to_the_callback_before_reading_it() -> None:
    root = make_tree({"a.py": "x\n", "b.py": "y\n", "c.py": "z\n"})
    seen: list[tuple[int, int]] = []
    discover(root, _settings(), on_candidate=lambda done, total: seen.append((done, total)))
    assert seen == [(0, 3), (1, 3), (2, 3)]


def test_an_exception_from_the_callback_stops_discovery() -> None:
    root = make_tree({"a.py": "x\n", "b.py": "y\n"})

    def stop(done: int, total: int) -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        discover(root, _settings(), on_candidate=stop)


def test_hostile_tree_walk_completes_and_writes_nothing_outside_the_root() -> None:
    root = make_hostile_tree()
    report = DiscoveryReport()
    files = discover(root, _settings(max_file_size_bytes=1_000_000), report=report)
    paths = {f.path for f in files}
    assert "normal.py" in paths
    assert "huge.bin" not in paths  # too_large
    assert "invalid.txt" not in paths
    assert report.skipped[SkipReason.UNDECODABLE] == 1
    for source_file in files:
        assert ".." not in source_file.path.split("/")


def test_discovery_report_counts_skip_reasons() -> None:
    report = DiscoveryReport()
    report.record(SkipReason.BINARY)
    report.record(SkipReason.IGNORED)
    report.record(SkipReason.IGNORED)
    assert report.skipped == {SkipReason.BINARY: 1, SkipReason.IGNORED: 2}


def _source_file(path: str, language: Language, line_count: int) -> SourceFile:
    return SourceFile(
        path=path,
        sha256="a" * 64,
        size_bytes=10,
        language=language,
        line_count=line_count,
        encoding="utf-8",
    )


def test_build_inventory_sorts_by_line_count_then_breaks_ties_by_enum_value() -> None:
    # discover() cannot produce more than one language until E06-02 (language detection is out
    # of this issue's scope), so the tie-break itself is tested directly against SourceFile,
    # not through a discovery run.
    files = [
        _source_file("a.go", Language.GO, 5),
        _source_file("b.py", Language.PYTHON, 10),
        _source_file("c.js", Language.JAVASCRIPT, 10),  # ties PYTHON on line count
    ]
    inventory = build_inventory(files)
    # PYTHON ties JAVASCRIPT at 10 lines; "javascript" < "python" by enum value, so it sorts first.
    assert inventory.languages == (
        (Language.JAVASCRIPT, 10),
        (Language.PYTHON, 10),
        (Language.GO, 5),
    )


def _can_create_symlinks() -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "target").mkdir()
        try:
            (root / "link").symlink_to(root / "target", target_is_directory=True)
        except OSError:
            return False
        return True


@pytest.mark.skipif(not _can_create_symlinks(), reason="symbolic links are not permitted here")
def test_symlink_pointing_outside_the_root_is_skipped() -> None:
    root = make_tree({"a.py": "x = 1\n"})
    outside = make_tree({"secret.py": "z = 1\n"})
    (root / "escape").symlink_to(outside, target_is_directory=True)
    files = discover(root, _settings())
    assert [f.path for f in files] == ["a.py"]


@pytest.mark.skipif(not _can_create_symlinks(), reason="symbolic links are not permitted here")
def test_symlink_loop_does_not_hang_the_walk() -> None:
    root = make_tree({"a.py": "x = 1\n"})
    loop_dir = root / "loopy"
    loop_dir.mkdir()
    (loop_dir / "self").symlink_to(loop_dir, target_is_directory=True)
    files = discover(root, _settings())  # must return, not hang
    assert [f.path for f in files] == ["a.py"]


def test_a_directory_past_the_depth_limit_is_skipped_and_counted() -> None:
    root = make_tree({"a.py": "x = 1\n", "d1/d2/d3/deep.py": "y = 2\n"})
    report = DiscoveryReport()
    files = discover(root, _settings(max_depth=2), report=report)
    assert [f.path for f in files] == ["a.py"]
    assert report.skipped == {SkipReason.TOO_DEEP: 1}


def test_own_output_is_skipped_whatever_the_excludes_say(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    for name in ("state", "docs"):
        (tmp_path / name).mkdir(parents=True)
        (tmp_path / name / "f.json").write_text("{}\n", encoding="utf-8")
    for name in ("report.json", "edited.json", "evil.py"):
        (tmp_path / "docs" / name).write_text(f"[{name!r}]\n", encoding="utf-8")
    state = tmp_path / "record"
    record_reports(state, [tmp_path / "docs" / n for n in ("report.json", "edited.json")])
    # A record a project brings along can name report files only, never source code.
    data = json.loads((state / RECORD).read_text(encoding="utf-8"))
    evil = (tmp_path / "docs" / "evil.py").resolve()
    data["files"][str(evil)] = hashlib.sha256(evil.read_bytes()).hexdigest()
    (state / RECORD).write_text(json.dumps(data), encoding="utf-8")
    (tmp_path / "docs" / "edited.json").write_text("{}\n", encoding="utf-8")
    settings = Settings.model_validate({"ingest": {"excludes": []}})
    report = DiscoveryReport()
    found = discover(
        tmp_path,
        settings,
        report=report,
        own_output=[tmp_path / "state", state],
        own_reports=written_reports(state),
    )
    # The client's files beside a report are read, and a report somebody changed is read too.
    assert [str(item.path) for item in found] == [
        "app.py", "docs/edited.json", "docs/evil.py", "docs/f.json",
    ]  # fmt: skip
    assert report.as_record()["skipped"] == {"excluded": 3}


def test_an_output_directory_above_the_scan_root_hides_nothing(tmp_path: Path) -> None:
    root = tmp_path / "out" / "project"
    root.mkdir(parents=True)
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    assert len(discover(root, Settings(), own_output=[tmp_path / "out", root])) == 1


SCOPED = {
    "legacy/a.py": "x = 1\n",
    "services/api/a.py": "x = 1\n",
    "services/api/tests/t.py": "x = 1\n",
    "web/a.ts": "let x = 1;\n",
}


@pytest.mark.parametrize(
    ("scan", "found"),
    [
        ({"exclude": ["legacy/**"]}, ["services/api/a.py", "services/api/tests/t.py", "web/a.ts"]),
        ({"exclude": ["./legacy/", "**/*.ts", "tests"]}, ["services/api/a.py"]),
        ({"include": ["services/**"]}, ["services/api/a.py", "services/api/tests/t.py"]),
        ({"include": ["services"], "exclude": ["services/api/tests/**"]}, ["services/api/a.py"]),
        ({"include": ["**/*.ts"]}, ["web/a.ts"]),
    ],
)
def test_scan_include_and_exclude_decide_which_files_are_read(
    scan: dict[str, list[str]], found: list[str]
) -> None:
    report = DiscoveryReport()
    files = discover(make_tree(SCOPED), Settings.model_validate({"scan": scan}), report=report)
    assert [f.path for f in files] == found
    assert report.skipped[SkipReason.EXCLUDED] >= 1


def test_the_globs_start_at_the_project_root_when_a_directory_below_it_is_scanned() -> None:
    root = make_tree(SCOPED)
    settings = Settings.model_validate({"scan": {"exclude": ["services/api/tests/**"]}})
    files = discover(root / "services" / "api", settings, project_root=root)
    assert [f.path for f in files] == ["a.py"]


def test_scan_can_switch_off_the_gitignore_rules() -> None:
    root = make_tree({".gitignore": "a.py\n", "a.py": "x = 1\n"})
    assert "a.py" not in [f.path for f in discover(root, Settings())]
    settings = Settings.model_validate({"scan": {"respect_gitignore": False}})
    assert "a.py" in [f.path for f in discover(root, settings)]


def test_the_scan_section_limits_apply_like_the_ingest_ones() -> None:
    root = make_tree({"big.py": "x = 1\n" * 400, "a.py": "x = 1\n", "b.py": "y = 2\n"})
    report = DiscoveryReport()
    small = Settings.model_validate({"scan": {"max_file_size_kb": 2}})
    assert [f.path for f in discover(root, small, report=report)] == ["a.py", "b.py"]
    assert report.skipped == {SkipReason.TOO_LARGE: 1}
    with pytest.raises(LimitExceededError) as raised:
        discover(root, Settings.model_validate({"scan": {"max_files": 2}}))
    assert (raised.value.kind, raised.value.budget) == (LimitKind.FILE_COUNT, 2)
    heavy = make_tree({f"f{n}.py": "x = 1\n" * 50_000 for n in range(4)})
    with pytest.raises(LimitExceededError) as raised:
        discover(heavy, Settings.model_validate({"scan": {"max_total_size_mb": 1}}))
    assert raised.value.kind is LimitKind.TOTAL_BYTES


def test_of_two_limits_the_lower_one_counts_and_the_defaults_change_nothing() -> None:
    untouched = effective_ingest(Settings())
    assert untouched == IngestSettings()
    both = Settings.model_validate(
        {"scan": {"max_file_size_kb": 10_000, "max_files": 9}, "ingest": {"max_files": 5}}
    )
    assert effective_ingest(both).max_file_size_bytes == 5_000_000
    assert effective_ingest(both).max_files == 5


def test_utf_16_source_is_read_and_binary_content_under_a_source_name_is_counted_apart() -> None:
    root = make_tree({"a.py": "x = 1\n"})
    (root / "Win.cs").write_bytes(b"\xff\xfe" + "class Win { }\n".encode("utf-16-le"))
    (root / "hidden.php").write_bytes(b"<?php system($_GET['c']); // \x00\n")
    (root / "lib.rs").write_bytes(b"fn main() {} // \x00\n")
    (root / "logo.png").write_bytes(b"\x89PNG\x00\x00")
    report = DiscoveryReport()
    files = discover(root, Settings(), report=report)
    assert [(f.path, f.encoding) for f in files] == [("Win.cs", "utf-16-le"), ("a.py", "utf-8")]
    assert report.skipped == {SkipReason.BINARY: 1, SkipReason.BINARY_SOURCE: 2}


def test_a_directory_that_cannot_be_listed_is_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    root = make_tree({"a.py": "x = 1\n", "locked/b.py": "y = 2\n"})
    listed = os.scandir

    def scandir(path: Path) -> object:
        if Path(path).name == "locked":
            raise PermissionError
        return listed(path)

    monkeypatch.setattr(os, "scandir", scandir)
    report = DiscoveryReport()
    assert [f.path for f in discover(root, Settings(), report=report)] == ["a.py"]
    assert report.skipped == {SkipReason.UNREADABLE: 1}
