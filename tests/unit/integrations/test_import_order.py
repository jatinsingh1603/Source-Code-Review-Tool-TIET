"""Each module of the conversation on a pull request loads on its own (E34).

``integrations.conversation`` knows no host and ``integrations.github`` is built on it, while the
report reads the finding view of the GitHub package. In a circle of imports it would depend on what
was loaded before whether a module loads, so each one is loaded in a fresh interpreter.
"""

import subprocess
import sys

import pytest


@pytest.mark.parametrize(
    "statement",
    [
        "import codekavach.integrations.conversation",
        "import codekavach.integrations.pull_report",
        "import codekavach.integrations.github.findings",
        "from codekavach.integrations.github import run_pull_request, run_github_sync",
    ],
)
def test_a_module_loads_whatever_was_loaded_before(statement: str) -> None:
    done = subprocess.run(  # noqa: S603 - this interpreter and a fixed statement
        [sys.executable, "-c", statement], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr


def test_the_github_package_names_only_what_it_has() -> None:
    from codekavach.integrations import github  # noqa: PLC0415

    assert all(callable(getattr(github, name)) for name in github.__all__)
    with pytest.raises(AttributeError, match="no attribute 'nothing'"):
        _ = github.nothing
