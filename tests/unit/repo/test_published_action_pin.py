"""The commit that clients are told to pin the GitHub Action to has the action we mean.

The README, the example workflows and the guide pinned a commit from before the job summary escaped
finding titles, and nothing noticed. A pin cannot be the commit that contains it, so the files that
run are compared, not the ones that carry the pin.
"""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
PUBLISHED = ("action/README.md", "action/examples/codekavach-pr.yml",
             "action/examples/codekavach-publish.yml",
             "action/examples/codekavach-weekly.yml", "docs/guide/github-action.md",
             "ui/src/pages/IntegrationsPage.tsx")  # fmt: skip
HOOK = (".pre-commit-hooks.yaml", "ui/src/pages/IntegrationsPage.tsx")
EXECUTED = ("action/action.yml", "action/run.sh")
USE = re.compile(r"Source-Code-Review-Tool-TIET/action@(\S+)(?: # (.+))?")

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(
        shutil.which("git") is None or not (ROOT / ".git").exists(), reason="needs the git history"
    ),
]


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True, check=False,
    )  # fmt: skip


def pins() -> dict[str, list[tuple[str, str]]]:
    return {name: USE.findall((ROOT / name).read_text(encoding="utf-8")) for name in PUBLISHED}


@pytest.fixture(scope="module")
def pin() -> str:
    """The one pinned commit, present in this clone."""
    commit = next(iter(pins().values()))[0][0]
    if git("cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
        if git("rev-parse", "--is-shallow-repository").stdout.strip() == "true":
            pytest.skip("a shallow clone does not have the pinned commit")
        pytest.fail(f"the pinned commit {commit} is not in the history")
    return commit


def test_every_published_pin_is_the_same_full_commit() -> None:
    found = pins()
    assert all(found.values()), f"no pin in {[name for name, uses in found.items() if not uses]}"
    assert len({use for uses in found.values() for use in uses}) == 1, found
    commit, label = found[PUBLISHED[0]][0]
    assert re.fullmatch(r"[0-9a-f]{40}", commit)
    assert re.fullmatch(r"v\d+\.\d+\.\d+|main, \d{4}-\d{2}-\d{2}", label), label


def test_the_published_pre_commit_hook_has_the_same_pin() -> None:
    # ``rev: main`` is fetched once and never again, and is refused by pre-commit's own check.
    (use,) = set(pins()[PUBLISHED[0]])
    for name in HOOK:
        text = (ROOT / name).read_text(encoding="utf-8")
        assert re.findall(r"rev: (\S+)(?: # (.+))?", text) == [use], name


def test_the_list_of_published_pins_is_complete() -> None:
    listed = git("grep", "-lE", "Source-Code-Review-Tool-TIET/action@", "--", ".", ":!tests")
    assert set(listed.stdout.split()) == set(PUBLISHED)


def test_the_pin_is_in_the_history_and_its_label_is_true(pin: str) -> None:
    assert git("merge-base", "--is-ancestor", pin, "HEAD").returncode == 0
    label = pins()[PUBLISHED[0]][0][1]
    if label.startswith("v"):
        assert git("rev-parse", f"{label}^{{commit}}").stdout.strip() == pin
    else:
        assert git("show", "-s", "--format=%cs", pin).stdout.strip() == label.split(", ")[1]


def test_the_pin_runs_the_current_action_or_that_of_the_latest_release(pin: str) -> None:
    tags = git("tag", "--list", "v*", "--sort=-version:refname", "--merged", "HEAD").stdout.split()
    current = [(ROOT / name).read_text(encoding="utf-8") for name in EXECUTED]
    accepted = [current]
    if tags:
        accepted.append([git("show", f"{tags[0]}:{name}").stdout for name in EXECUTED])
    pinned = [git("show", f"{pin}:{name}").stdout for name in EXECUTED]
    assert pinned in accepted, (
        "the pinned action is outdated: move the pins as docs/process/releasing.md describes"
    )


@pytest.mark.parametrize("name", PUBLISHED)
def test_every_checkout_a_client_copies_leaves_no_token_behind(name: str) -> None:
    text = (ROOT / name).read_text(encoding="utf-8")
    steps = text.split("uses: actions/checkout@")[1:]
    assert all("persist-credentials: false" in step.split("- uses:")[0] for step in steps)
