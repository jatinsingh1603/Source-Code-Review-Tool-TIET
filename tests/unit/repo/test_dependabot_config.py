"""The Dependabot configuration: ecosystems, schedule, commit prefix and labels (E01-28)."""

import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG = REPO_ROOT / ".github" / "dependabot.yml"

# Labels of the project that Dependabot may put on a pull request. A label that does not exist
# in the repository is a configuration error on GitHub's side, so the list is kept here.
ALLOWED_LABELS = frozenset({"type:infra", "area:packaging", "area:core", "area:hardening"})
ECOSYSTEMS = [
    ("uv", "/"),
    ("github-actions", "/"),
    ("devcontainers", "/"),
    ("docker", "/.devcontainer"),
    ("npm", "/ui"),
    ("npm", "/extensions/vscode"),
    ("docker", "/deploy/docker"),
]


@pytest.fixture(scope="module")
def config() -> dict[str, Any]:
    loaded = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def test_version_and_ecosystems(config: dict[str, Any]) -> None:
    assert config["version"] == 2
    entries = [(entry["package-ecosystem"], entry["directory"]) for entry in config["updates"]]
    assert entries == ECOSYSTEMS


def test_every_manifest_of_the_repository_is_covered() -> None:
    tracked = subprocess.run(
        ["git", "ls-files", "*package-lock.json", "*Dockerfile*"],  # noqa: S607
        cwd=REPO_ROOT, capture_output=True, text=True, check=True,
    ).stdout.splitlines()  # fmt: skip
    ours = {
        ("npm" if path.endswith(".json") else "docker", f"/{Path(path).parent.as_posix()}")
        for path in tracked
        if not path.startswith(("fixtures/", "tests/", "docs/", "src/"))
    }
    assert ours <= set(ECOSYSTEMS), ours - set(ECOSYSTEMS)


def test_every_entry_is_weekly_prefixed_limited_and_labelled(config: dict[str, Any]) -> None:
    for entry in config["updates"]:
        name = entry["package-ecosystem"]
        assert entry["commit-message"] == {"prefix": "infra"}, name
        assert entry["schedule"]["interval"] == "weekly", name
        assert entry["schedule"]["day"] == "monday", name
        assert entry["schedule"]["timezone"] == "Asia/Kolkata", name
        assert entry["cooldown"]["default-days"] >= 7, name
        assert isinstance(entry["open-pull-requests-limit"], int), name
        assert entry["open-pull-requests-limit"] > 0, name
        assert entry["labels"], name
        assert set(entry["labels"]) <= ALLOWED_LABELS, name


def test_groups_leave_major_updates_ungrouped(config: dict[str, Any]) -> None:
    python, actions = config["updates"][:2]
    assert set(python["groups"]) == {"dev-tools", "runtime-minor-patch"}
    for group in python["groups"].values():
        assert group["update-types"] == ["minor", "patch"]
    assert python["groups"]["dev-tools"]["dependency-type"] == "development"
    assert python["groups"]["runtime-minor-patch"]["dependency-type"] == "production"
    assert actions["groups"] == {"actions": {"patterns": ["*"]}}


def test_prefix_gives_subjects_that_pass_the_commit_check() -> None:
    import importlib.util  # noqa: PLC0415
    import sys  # noqa: PLC0415

    script = REPO_ROOT / "tools" / "dev" / "check_commit_msg.py"
    spec = importlib.util.spec_from_file_location("check_commit_msg", script)
    assert spec is not None
    assert spec.loader is not None
    checker = importlib.util.module_from_spec(spec)
    sys.modules["check_commit_msg"] = checker
    spec.loader.exec_module(checker)
    assert checker.validate("infra: bump ruff from 0.16.0 to 0.16.1") == []
    assert checker.validate("infra: bump the dev-tools group with 3 updates") == []
    assert (
        checker.validate("infra: bump actions/checkout from 7.0.0 to 7.0.1 in the actions group")
        == []
    )


def test_the_guide_documents_handling() -> None:
    guide = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    section = guide.split("## 9. Dependencies", 1)[1].split("\n## ", 1)[0]
    for phrase in ("Dependabot", "`infra:` prefix", "auto-merge", "upstream changelog"):
        assert phrase in section, phrase


@pytest.mark.parametrize(
    ("directory", "image"),
    [("/.devcontainer", "mcr.microsoft.com/devcontainers/python"), ("/deploy/docker", "python")],
)
def test_the_images_keep_their_python_version(
    config: dict[str, Any], directory: str, image: str
) -> None:
    docker = next(e for e in config["updates"] if e["directory"] == directory)
    (rule,) = docker["ignore"]
    assert rule["dependency-name"] == image
    assert set(rule["update-types"]) == {
        "version-update:semver-major",
        "version-update:semver-minor",
    }
