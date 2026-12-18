"""Size ceilings for the bundle and the images (#288), checked when a measurement exists."""

import json
import os
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
BUDGETS = REPO_ROOT / "deploy" / "budgets.toml"
MB = 1_000_000


def _budgets() -> dict[str, dict[str, object]]:
    with BUDGETS.open("rb") as handle:
        return tomllib.load(handle)


def _ceiling(table: str, key: str) -> int:
    value = _budgets()[table][key]
    assert isinstance(value, int)
    return value * MB


def _size(path: Path) -> int:
    return sum(item.stat().st_size for item in path.rglob("*") if item.is_file())


def _bundle_dir() -> Path:
    named = os.environ.get("CODEKAVACH_BUNDLE_DIR", "")
    if not named:
        pytest.skip("CODEKAVACH_BUNDLE_DIR names no built bundle")
    bundle = Path(named)
    if not (bundle / "MANIFEST.json").is_file():
        pytest.skip(f"{bundle} holds no built bundle")
    return bundle


def test_every_budget_is_a_positive_whole_number_of_megabytes() -> None:
    budgets = _budgets()
    assert set(budgets) == {"bundle", "image"}
    assert set(budgets["image"]) == {"cli_mb", "full_mb", "server_mb"}
    for table in budgets.values():
        assert all(isinstance(value, int) and value > 0 for value in table.values())


def test_the_deploy_readme_states_the_budgets() -> None:
    readme = (REPO_ROOT / "deploy" / "README.md").read_text(encoding="utf-8")
    assert "budgets.toml" in readme
    for table in _budgets().values():
        for value in table.values():
            assert f"{value} MB" in readme


def test_each_wheel_set_of_the_bundle_fits_its_budget() -> None:
    bundle = _bundle_dir()
    ceiling = _ceiling("bundle", "per_wheel_set_mb")
    sets = [path for path in (bundle / "wheels").iterdir() if path.is_dir()]
    assert sets, "the bundle has no wheel set"
    for wheel_set in sets:
        size = _size(wheel_set)
        assert size <= ceiling, f"{wheel_set.name}: {size / MB:.1f} MB over {ceiling // MB} MB"


def test_the_advisory_mirror_fits_its_budget() -> None:
    bundle = _bundle_dir()
    if not (bundle / "sca").is_dir():
        pytest.skip("the bundle was built without the OSV mirror")
    size = _size(bundle / "sca")
    ceiling = _ceiling("bundle", "sca_mb")
    assert size <= ceiling, f"sca: {size / MB:.1f} MB over {ceiling // MB} MB"


@pytest.mark.parametrize("name", ["cli", "full", "server"])
def test_each_local_image_fits_its_budget(name: str) -> None:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not installed")
    info = subprocess.run(
        [docker, "image", "inspect", f"codekavach-{name}:local"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if info.returncode != 0:
        pytest.skip(f"no codekavach-{name}:local image to measure")
    size = int(json.loads(info.stdout)[0]["Size"])
    ceiling = _ceiling("image", f"{name}_mb")
    assert size <= ceiling, f"codekavach-{name}: {size / MB:.0f} MB over {ceiling // MB} MB"
