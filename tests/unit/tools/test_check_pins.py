"""``tools/dev/check_pins.py``: nothing a build or a workflow fetches may change under us."""

import shutil
import subprocess
from pathlib import Path

import pytest
from tools.dev import check_pins as pins

ROOT = Path(__file__).resolve().parents[3]
COMMIT = "1" * 40
DIGEST = "sha256:" + "0" * 64

WORKFLOW = f"""
jobs:
  build:
    steps:
      - uses: actions/checkout@{COMMIT} # v7
      - uses: ./action
      - uses: docker://alpine@{DIGEST}
      - run: npx --no-install vsce package
"""
DOCKERFILE = f"""
# FROM python:3.12 in a comment is no instruction
ARG BASE_IMAGE=python:3.12-slim@{DIGEST}
FROM --platform=$BUILDPLATFORM ${{BASE_IMAGE}} AS build
COPY --from=ghcr.io/astral-sh/uv:0.13@{DIGEST} \\
  /uv /bin/
FROM scratch
COPY --from=build /app /app
COPY --from=0 /etc /etc
"""
COMPOSE = f"""
services:
  own:
    image: ${{CODEKAVACH_IMAGE:-codekavach:local}}
  model:
    image: ${{OLLAMA_IMAGE:-ollama/ollama:1@{DIGEST}}}
"""
EXPORT = f"""# by uv
-e .
anyio==4.0 \\
    --hash={DIGEST} \\
    # via httpx
tzdata==2026.1 ; sys_platform == 'win32' \\
    --hash={DIGEST}
"""


def tree(root: Path, **changed: str) -> Path:
    files = {
        ".github/workflows/ci.yml": changed.get("workflow", WORKFLOW),
        "deploy/docker/Dockerfile.server": changed.get("dockerfile", DOCKERFILE),
        "docker-compose.yml": changed.get("compose", COMPOSE),
        "requirements.txt": changed.get("export", EXPORT),
        # Not ours: a sample application, and what npm unpacked.
        "fixtures/app/Dockerfile": "FROM python:3\n",
        "ui/node_modules/x/Dockerfile": "FROM node\n",
    }
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def run(root: Path) -> int:
    return pins.main(["--root", str(root), "--export", str(root / "requirements.txt")])


def test_a_correctly_pinned_tree_passes(tmp_path: Path) -> None:
    assert run(tree(tmp_path)) == 0


@pytest.mark.parametrize(
    ("changed", "code", "subject"),
    [
        ({"workflow": WORKFLOW.replace(COMMIT, "v7")}, "PIN001", "actions/checkout@v7"),
        ({"workflow": WORKFLOW.replace(f"@{DIGEST}", ":3")}, "PIN001", "docker://alpine:3"),
        ({"workflow": WORKFLOW.replace("--no-install", "--yes")}, "PIN005", "npx --yes vsce"),
        (
            {"dockerfile": DOCKERFILE.replace(f"3.12-slim@{DIGEST}", "3.12-slim")},
            "PIN002",
            "python:3.12-slim",
        ),
        (
            {"dockerfile": DOCKERFILE.replace(f"uv:0.13@{DIGEST}", "uv:0.13")},
            "PIN002",
            "ghcr.io/astral-sh/uv:0.13",
        ),
        ({"dockerfile": "FROM ${NOWHERE_SET}\n"}, "PIN002", "${NOWHERE_SET}"),
        ({"compose": COMPOSE.replace(f"@{DIGEST}", "")}, "PIN003", "ollama/ollama:1"),
        ({"export": EXPORT + "httpx==1.0\n"}, "PIN004", "httpx==1.0"),
        ({"export": "# nothing\n"}, "PIN004", "export"),
    ],
)
def test_each_planted_violation_fails_and_is_named(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    changed: dict[str, str],
    code: str,
    subject: str,
) -> None:
    assert run(tree(tmp_path, **changed)) == 1
    (line,) = capsys.readouterr().err.splitlines()
    assert f" {code} {subject}" in line


def test_this_repository_is_pinned(tmp_path: Path) -> None:
    assert pins.check_workflows(ROOT) == []
    assert pins.check_dockerfiles(ROOT) == []
    export = tmp_path / "requirements.txt"
    command = [shutil.which("uv") or "uv", *pins.EXPORT_COMMAND[1:], "--offline"]
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True)
    export.write_text(done.stdout, encoding="utf-8")
    assert pins.check_requirements(export) == []
