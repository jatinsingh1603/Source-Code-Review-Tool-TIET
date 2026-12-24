"""Every file that carries the product's version carries the same one (#292).

``pyproject.toml`` holds it. ``npm`` and Helm chart versions are SemVer and have no form for
``.dev0``, so they carry the release the development version leads to. The documents follow: they
may name a file by its version, and they may send a reader to published downloads only when the
version is that of a release.
"""

import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

from codekavach import __version__

ROOT = Path(__file__).resolve().parents[3]
VERSION: str = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
RELEASE = re.sub(r"(a|b|rc)\d+|\.dev\d+", "", VERSION)
BUILD = {
    "docker-compose.yml": r"\$\{CODEKAVACH_VERSION:-([^}]+)\}",
    ".env.example": r"^#?CODEKAVACH_VERSION=(\S+)$",
    "deploy/docker/Dockerfile.server": r"^ARG VERSION=(\S+)$",
    "deploy/docker/Dockerfile.cli": r"^ARG VERSION=(\S+)$",
    "deploy/docker/Dockerfile.full": r"^ARG VERSION=(\S+)$",
    "docs/guide/deploy.md": r"^\| `VERSION`, `REVISION` \| `([^`]+)`",
}
# Ways to say "download the release", which is a dead end until there is one.
DOWNLOAD = re.compile(
    r"gh release download|Source-Code-Review-Tool-TIET/releases|@v\d+\.\d+\.\d+|"
    r"on the (?:repository's )?Releases page|every release carries",
    re.IGNORECASE,
)
READER = ("README.md", "docs/getting-started", "docs/guide", "docs/handover.md", "extensions")

pytestmark = pytest.mark.unit


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_the_package_and_its_lock_entry_have_the_version() -> None:
    assert __version__ == VERSION
    lock = tomllib.loads(_text("uv.lock"))
    assert [p["version"] for p in lock["package"] if p["name"] == "codekavach"] == [VERSION]


@pytest.mark.parametrize("name", sorted(BUILD))
def test_the_build_files_default_to_the_version(name: str) -> None:
    found = re.findall(BUILD[name], _text(name), re.MULTILINE)
    assert found, f"{name} no longer has the version where this test looks"
    assert set(found) == {VERSION}


@pytest.mark.parametrize("folder", ["ui", "extensions/vscode"])
def test_the_npm_packages_have_the_release(folder: str) -> None:
    assert json.loads(_text(f"{folder}/package.json"))["version"] == RELEASE
    lock = json.loads(_text(f"{folder}/package-lock.json"))
    assert (lock["version"], lock["packages"][""]["version"]) == (RELEASE, RELEASE)


def test_the_helm_chart_has_the_version() -> None:
    chart = yaml.safe_load(_text("deploy/helm/codekavach/Chart.yaml"))
    assert (chart["version"], chart["appVersion"]) == (RELEASE, VERSION)


def _pages() -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", *READER],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    return [name for name in listed.split("\0") if name.endswith(".md")]


def test_the_documents_name_the_extension_file_that_is_built() -> None:
    named = {
        found: page
        for page in _pages()
        for found in re.findall(r"codekavach-(\d+\.\d+\.\d+)\.vsix", _text(page))
    }
    assert set(named) <= {RELEASE}, named


def test_no_page_promises_a_download_before_there_is_a_release() -> None:
    if RELEASE == VERSION:
        pytest.skip("this is the version of a release")
    promised = [
        f"{page}: {found[0]}" for page in _pages() if (found := DOWNLOAD.search(_text(page)))
    ]
    assert not promised, promised
