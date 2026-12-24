"""Check that everything a build or a workflow fetches is pinned to its content (E40-02).

Usage::

    python tools/dev/check_pins.py [--root .] [--export FILE | --write-export FILE]

``PIN001``  a workflow or the composite action uses an action by tag or branch, not by the
            40-character commit it names, or a container action without a digest;
``PIN002``  a Dockerfile builds on an image without a ``sha256`` digest;
``PIN003``  a compose file runs somebody else's image without a digest;
``PIN004``  a runtime requirement of the locked export carries no hash;
``PIN005``  a workflow runs an npm package that ``package-lock.json`` does not pin
            (``npx --yes PACKAGE``).

Without ``--export`` the requirements come from ``uv export --locked``, which also fails when
``uv.lock`` is out of date. Images CodeKavach publishes itself (``codekavach:local``) are built from
the checkout and have no digest to pin. The rules are explained in
``docs/security/dependency-policy.md``.
"""

import argparse
import re
import subprocess
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import yaml

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
EXPORT_COMMAND: Final = (
    "uv", "export", "--locked", "--no-dev", "--all-extras", "--no-emit-project",
    "--format", "requirements-txt",
)  # fmt: skip
_COMMIT: Final = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
_DIGEST: Final = re.compile(r"@sha256:[0-9a-f]{64}$")
_VARIABLE: Final = re.compile(r"\$\{?(\w+)(?::-([^}]*))?\}?")
_OWN_IMAGE: Final = re.compile(r"^(?:ghcr\.io/[\w.-]+/)?codekavach[\w-]*(?::|$)")
_NPX: Final = re.compile(r"\bnpx\s+(?:--yes|-y)\b[^\n]*")


@dataclass(frozen=True)
class Problem:
    """One thing that is not pinned."""

    code: str
    path: str
    subject: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}: {self.code} {self.subject}: {self.message}"


def _yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _steps(data: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Every step, and every job that calls a reusable workflow, of a workflow or an action."""
    for job in (data.get("jobs") or {}).values():
        yield job
        yield from job.get("steps") or ()
    yield from (data.get("runs") or {}).get("steps") or ()


def _files(root: Path, *patterns: str) -> list[Path]:
    return sorted({path for pattern in patterns for path in root.glob(pattern) if path.is_file()})


def check_workflows(root: Path) -> list[Problem]:
    """Unpinned actions and packages in the workflows, the composite action and its examples."""
    problems = []
    for path in _files(
        root, ".github/workflows/*.y*ml", "action/action.yml", "action/examples/*.y*ml"
    ):
        name = path.relative_to(root).as_posix()
        for step in _steps(_yaml(path)):
            used = step.get("uses")
            if isinstance(used, str) and not used.startswith("./"):
                pinned = _DIGEST if used.startswith("docker://") else _COMMIT
                if not pinned.search(used):
                    problems.append(
                        Problem("PIN001", name, used, "pin the action to a full commit SHA")
                    )
            run = step.get("run")
            problems += [
                Problem("PIN005", name, found[0].strip(), "add the package to a package-lock.json")
                for found in _NPX.finditer(run if isinstance(run, str) else "")
            ]
    return problems


def _filled(image: str, values: dict[str, str]) -> str:
    """``image`` with its variables replaced; ``${NAME:-default}`` falls back to its default."""
    return _VARIABLE.sub(lambda m: values.get(m[1]) or m[2] or "", image)


def _instructions(text: str) -> Iterator[list[str]]:
    """The instructions of a Dockerfile as words, continuation lines joined."""
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    for line in "\n".join(lines).replace("\\\n", " ").splitlines():
        if line.strip():
            yield line.split()


def check_dockerfiles(root: Path) -> list[Problem]:
    """Images without a digest in the Dockerfiles and the compose files."""
    problems = []
    for path in _files(root, "**/Dockerfile*") if root.is_dir() else []:
        inside = path.relative_to(root)
        if {"node_modules", "fixtures", ".venv", ".claude", ".git"} & set(inside.parts):
            continue
        defaults: dict[str, str] = {}
        stages: set[str] = {"scratch"}
        for words in _instructions(path.read_text(encoding="utf-8")):
            keyword, rest = words[0].upper(), words[1:]
            if keyword == "ARG" and rest:
                key, _, value = rest[0].partition("=")
                defaults[key] = value.strip("\"'") or defaults.get(key, "")
            named = [word for word in rest if not word.startswith("--")]
            images = named[:1] if keyword == "FROM" else []
            if keyword == "COPY":
                images = [w.removeprefix("--from=") for w in rest if w.startswith("--from=")]
            for raw in images:
                image = _filled(raw, defaults)
                earlier = image in stages or (keyword == "COPY" and image.isdigit())
                if not earlier and not _DIGEST.search(image):
                    problems.append(
                        Problem(
                            "PIN002", inside.as_posix(), image or raw, "pin the image by digest"
                        )
                    )
            if keyword == "FROM" and len(named) > 2:  # FROM image AS stage
                stages.add(named[2])
    for path in _files(root, "docker-compose*.y*ml", "compose*.y*ml", "deploy/**/compose*.y*ml"):
        for service in _services(_yaml(path)):
            image = _filled(str(service.get("image") or ""), {})
            if image and not _DIGEST.search(image) and not _OWN_IMAGE.match(image):
                name = path.relative_to(root).as_posix()
                problems.append(Problem("PIN003", name, image, "pin the image by digest"))
    return problems


def _services(data: dict[str, Any]) -> list[dict[str, Any]]:
    return [service for service in (data.get("services") or {}).values() if service]


def check_requirements(export: Path) -> list[Problem]:
    """Requirements without a hash in an exported ``requirements.txt``."""
    text = export.read_text(encoding="utf-8").replace("\\\n", " ")
    requirements = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith(("#", "-"))
    ]
    if not requirements:
        return [Problem("PIN004", export.name, "export", "the export names no requirement")]
    return [
        Problem("PIN004", export.name, line.split()[0], "the requirement carries no sha256 hash")
        for line in requirements
        if not re.search(r"--hash=sha256:[0-9a-f]{64}\b", line)
    ]


def main(argv: Sequence[str] | None = None) -> int:
    """Print every problem; 1 when there is one."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--export", type=Path, help="a requirements export to check instead")
    parser.add_argument("--write-export", type=Path, help="keep the export at this path")
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()
    export: Path = args.export or args.write_export or root / "build" / "requirements.txt"
    if args.export is None:
        done = subprocess.run(EXPORT_COMMAND, cwd=root, capture_output=True, text=True, check=False)
        if done.returncode:
            sys.stderr.write(done.stderr)
            return 1
        export.parent.mkdir(parents=True, exist_ok=True)
        export.write_text(done.stdout, encoding="utf-8")
    problems = [*check_workflows(root), *check_dockerfiles(root), *check_requirements(export)]
    for problem in problems:
        sys.stderr.write(f"{problem}\n")
    if not problems:
        sys.stdout.write("every action, image and runtime requirement is pinned\n")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
