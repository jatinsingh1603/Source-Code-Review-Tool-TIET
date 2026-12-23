"""A scan never reads what CodeKavach wrote: reports and state inside the scanned directory.

The JSON report holds a SHA-256 for every file and finding, and the secret detector reported each as
a hard-coded credential, so every rescan of an unchanged directory found more than the last.
"""

import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from codekavach.cli.app import app
from codekavach.config import ConfigError, load_settings
from codekavach.core.models.enums import ScanStatus
from codekavach.core.models.finding import Finding
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.ingest.models import SourceFile
from tests.support.ingest import SALT_HEX

APP = 'import os\n\n\ndef run(name):\n    os.system("ls " + name)\n'


def scan(root: Path, output_dir: str | None) -> tuple[set[tuple[str, str, int]], set[str]]:
    """The findings (title, path, line) of one full scan without a model, and the files it read."""
    environment = {
        "CODEKAVACH_HOME": str(root.parent / "home"),
        "CODEKAVACH_LLM__ENABLED": "false",
        # A project that lists its own excludes and ignores no .gitignore gets the same protection.
        "CODEKAVACH_INGEST__RESPECT_GITIGNORE": "false",
    }
    if output_dir is not None:
        environment["CODEKAVACH_REPORTING__OUTPUT_DIR"] = output_dir
    loaded = load_settings(target=root, env=environment)
    outcome = run_scan(loaded, str(root), salt=ScanSalt.from_hex(SALT_HEX))
    assert outcome.scan.status is ScanStatus.COMPLETED
    store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
    found = {
        (item.title, str(item.locations[0].path), item.locations[0].start_line)
        for item in store.get_list(keys.FINDINGS, Finding)
    }
    return found, {str(item.path) for item in store.get_list(keys.FILES, SourceFile)}


@pytest.mark.parametrize("git", [True, False], ids=["git", "plain"])
@pytest.mark.parametrize("output_dir", [None, "docs/review"])
def test_three_scans_of_an_unchanged_directory_find_the_same(
    tmp_path: Path, git: bool, output_dir: str | None
) -> None:
    root = tmp_path / "repo"
    (root / "docs").mkdir(parents=True)
    (root / "app.py").write_text(APP, encoding="utf-8")
    (root / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
    if git:
        subprocess.run(["git", "init", "-q", str(root)], check=True)  # noqa: S607
    first, second, third = (scan(root, output_dir) for _ in range(3))
    assert (root / (output_dir or "codekavach-report") / "report.json").is_file()
    assert first[0], "the vulnerable line is reported"
    assert first == second == third
    assert first[1] == {"app.py", "docs/guide.md"}


def test_reports_written_into_a_source_directory_do_not_hide_it(tmp_path: Path) -> None:
    # Leaving out the whole directory made --output-dir src a scan that found nothing in src.
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(APP, encoding="utf-8")
    first, second = scan(root, "src"), scan(root, "src")
    assert (root / "src" / "report.json").is_file()
    assert first == second and first[0] and first[1] == {"src/app.py"}


def test_reports_of_an_earlier_output_directory_are_not_read(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(APP, encoding="utf-8")
    first = scan(root, "audit-2026")
    written = CliRunner().invoke(
        app,
        ["report", str(root), "--format", "json,sarif", "--output-dir", str(root / "handover"),
         "--name", "october"],
        env={"CODEKAVACH_HOME": str(root.parent / "home"), "CODEKAVACH_LLM__ENABLED": "false"},
    )  # fmt: skip
    assert written.exit_code == 0, written.output
    assert (root / "handover" / "october.json").is_file()
    assert scan(root, None) == first


def test_a_directory_with_other_files_cannot_be_the_state_directory(tmp_path: Path) -> None:
    # The state directory is left out of every scan, so this setting hid the code in src.
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text(APP, encoding="utf-8")
    (root / "codekavach.toml").write_text('[project]\nstate_dir = "src"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="did not write"):
        load_settings(target=root, env={"CODEKAVACH_HOME": str(tmp_path / "home")})
    assert [path.name for path in (root / "src").iterdir()] == ["app.py"]
