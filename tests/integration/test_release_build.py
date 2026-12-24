"""The archives of a release depend on the commit alone and hold nobody's data (E39-01)."""

import shutil
import subprocess
from pathlib import Path

import pytest
from tools.release import build as building
from tools.release import verify

ROOT = Path(__file__).resolve().parents[2]
EPOCH = 1_766_000_000
# What a scan, the server or a developer may leave in a work tree, at places the archives read.
LEFT = (
    ".codekavach/codekavach.db",
    "src/.codekavach/ledger/chain.ndjson",
    "src/codekavach/.codekavach/vault/vault.db",
    "rules/.codekavach/scans/scan_1/manifest.json",
    "rules/scan.vault",
    "data/.codekavach/ledger/payloads/aa/aa11",
    "fixtures/kavachbank/.codekavach/vault/vault.db",
    "fixtures/kavachbank/codekavach-report/report.html",
    "tests/unit/scan.ledger.jsonl",
    "src/codekavach/server/server.key",
    "docs/examples/.env",
)

pytestmark = [
    pytest.mark.skipif(shutil.which("uv") is None, reason="uv builds the archives"),
    pytest.mark.timeout(300),
    pytest.mark.xdist_group("wheel"),
]


def _tree(target: Path) -> Path:
    """The files that Git tracks, as a clone would have them."""
    names = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.split("\0")  # fmt: skip
    for name in filter(None, names):
        source = ROOT / name
        if source.is_file():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(source, target / name)
    return target


@pytest.fixture(scope="module")
def clean(tmp_path_factory: pytest.TempPathFactory) -> building.BuildResult:
    tree = _tree(tmp_path_factory.mktemp("one") / "clone")
    return building.build(tree / "out", root=tree, source_date_epoch=EPOCH, require_dashboard=False)


def test_two_builds_of_the_same_files_are_the_same_and_ignore_what_was_left(
    clean: building.BuildResult, tmp_path: Path
) -> None:
    tree = _tree(tmp_path / "another" / "place")
    for name in LEFT:
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text("client data\n", encoding="utf-8")
    again = building.build(
        tree / "out", root=tree, source_date_epoch=EPOCH, require_dashboard=False
    )
    for archive in (again.sdist, again.wheel):
        assert not building.private(building.members(archive))
    assert again.digests == clean.digests
    assert building.differences(clean.wheel.parent, again.wheel.parent) == []


def test_the_archives_hold_the_product_and_what_it_needs(clean: building.BuildResult) -> None:
    wheel = building.members(clean.wheel)
    assert "codekavach/py.typed" in wheel
    assert any(name.startswith("codekavach/data/cwe/") for name in wheel)
    assert not [n for n in wheel if n.startswith(("tests/", "docs/", "fixtures/", "tools/"))]
    sdist = building.members(clean.sdist)
    for name in ("LICENSE", "NOTICE.md", "CHANGELOG.md", "uv.lock", "hatch_build.py"):
        assert name in sdist
    assert verify._required(clean.wheel) == verify._required(clean.sdist)
    assert {"typer", "fastapi", "weasyprint"} <= verify._required(clean.wheel)


def test_a_release_without_its_dashboard_is_not_built(tmp_path: Path) -> None:
    tree = _tree(tmp_path / "clone")
    with pytest.raises(building.BuildError, match="is not built"):
        building.build(tree / "out", root=tree, source_date_epoch=EPOCH)
