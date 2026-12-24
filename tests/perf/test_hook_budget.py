"""What a warm check of one changed file costs on the sample project (E35, ADR-0044).

The budget covers the whole command, both processes and their imports included: it is what a person
or a coding assistant waits after an edit.
"""

import shutil
from pathlib import Path

import pytest

from tests.support.hook_project import Repository
from tests.support.hostile import git, has_git
from tests.support.perf import assert_within_budget, timed

pytestmark = [
    pytest.mark.perf,
    pytest.mark.skipif(not has_git(), reason="git is not installed"),
]
CHECK_SECONDS = 15.0
FIXTURE = Path(__file__).parents[2] / "fixtures" / "kavachbank"
EDIT = '\n\ndef by_name(cursor, name):\n    cursor.execute("SELECT id FROM a WHERE n = " + name)\n'


def test_a_warm_check_of_one_changed_file_is_within_budget(tmp_path: Path) -> None:
    root = tmp_path / "project"
    shutil.copytree(FIXTURE, root)
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "initial")
    repo = Repository(root)
    changed = root / "services" / "api" / "fraud_rules.py"
    before = changed.read_text(encoding="utf-8")
    assert repo.json("hook", "check")[0] == 0, "fills the caches"
    changed.write_text(before + EDIT, encoding="utf-8")
    (code, envelope), seconds = timed(lambda: repo.json("hook", "check"))
    assert code == 1 and envelope["data"]["checked"] is True
    assert_within_budget(seconds, CHECK_SECONDS, label="warm check of one changed file")
