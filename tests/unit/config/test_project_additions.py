"""What ``.github/codekavach.yml`` adds is as little trusted as the project file (#276)."""

from pathlib import Path
from typing import Any

import pytest

from codekavach.config import ConfigError, load_settings

pytestmark = pytest.mark.unit


def load(root: Path, additions: dict[str, Any], *, user: str = "", **options: Any) -> Any:
    (root / ".git").mkdir(exist_ok=True)
    home = root.parent / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    (home / "config.toml").write_text(user, encoding="utf-8")
    env = {"CODEKAVACH_HOME": str(home)}
    return load_settings(target=root, env=env, project_additions=additions, **options).settings


def test_additions_go_over_the_project_file_and_under_the_command_line(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "codekavach.toml").write_text(
        'config_version = 1\n[scan]\nfail_on = "critical"\n[ingest]\nexcludes = ["old/**"]\n',
        encoding="utf-8",
    )
    additions = {"scan": {"fail_on": "low"}, "ingest": {"excludes": ["gen/**"]}, "profile": "ci"}
    settings = load(root, additions)
    assert (settings.scan.fail_on, settings.profile) == ("low", "ci")
    assert {"old/**", "gen/**", "node_modules"} <= set(settings.ingest.excludes)
    over = load(root, additions, cli_overrides={"scan": {"fail_on": "high"}})
    assert over.scan.fail_on == "high"


@pytest.mark.parametrize(
    ("additions", "user"),
    [
        ({"integrations": {"github": {"dry_run": False}}}, ""),
        ({"privacy": {"level": "L1"}}, ""),
        ({"profile": "bank-strict"}, '[privacy]\nlevel = "L4"\nmin_level = "L4"\n'),
    ],
)
def test_additions_cannot_loosen_what_the_operator_set(
    tmp_path: Path, additions: dict[str, Any], user: str
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    with pytest.raises(ConfigError, match=r"CK-CFG-04[01]"):
        load(root, additions, user=user)
