"""Build the air-gapped bundle (E39-02) on a connected machine.

Usage::

    python tools/bundle/build_bundle.py --out dist/bundle \\
        [--platform manylinux_2_28_x86_64 ...] [--python 3.12 ...] [--include-models] \\
        [--wheelhouse DIR] [--requirements FILE] [--project-wheel FILE] \\
        [--osv-mirror DIR | --no-osv] [--image FILE] [--pack]

The bundle is a directory ``codekavach-airgapped-<version>`` under ``--out`` holding everything
CodeKavach needs at run time, so the target machine needs no network at all:

    wheels/requirements.txt             ``uv export --locked --no-dev --all-extras`` with hashes
    wheels/codekavach-<v>-py3-none-any.whl
    wheels/cp312-manylinux_2_28_x86_64/ one wheel set per interpreter and platform, including the
                                        precompiled tree-sitter grammar wheels; a requirement with
                                        no wheel for a set fails the build (no source builds)
    rules/ data/ fixtures/kavachbank    rule packs, mapping tables (with data/SOURCES.yaml and its
                                        retrieval date) and the synthetic sample project
    sca/                                the dated OSV, KEV and EPSS mirror with its snapshot.json
    docs/                               the built documentation site, when ``site/`` exists
    models/MODELS.json, README.txt      with --include-models: the checksum list of permitted
                                        GGUF and safetensors weights and how to pull them; never
                                        the weights themselves
    profile/airgapped.toml              the built-in air-gapped profile the installers make default
    compose/                            docker-compose.yml and .env.example
    image/                              with --image: a ``docker save`` of the server image
    install.sh, install.ps1             the offline installers
    tools/verify_bundle.py              the verifier, standard library only
    MANIFEST.json, SHA256SUMS           every file above with size, sha256, SPDX licence,
                                        distribution mode and data notice

``--wheelhouse`` takes wheels already downloaded (for example by ``pip download``); without it the
script runs ``pip download --only-binary=:all:`` once per set, which needs the network. Either way
each wheel's sha256 must be one of the hashes ``requirements.txt`` records.
"""

import argparse
import datetime as dt
import email.parser
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # run as a script from any directory
    sys.path.insert(0, str(REPO_ROOT))

from packaging.markers import Marker  # noqa: E402 - needs the path above for the tools import
from packaging.tags import Tag, compatible_tags, cpython_tags  # noqa: E402
from packaging.utils import canonicalize_name, parse_wheel_filename  # noqa: E402
from tools.bundle.verify_bundle import (  # noqa: E402
    MANIFEST_NAME,
    MODELS_NAME,
    SUMS_NAME,
    BundleManifest,
    Component,
    bundle_files,
    file_sha256,
)

DEFAULT_PLATFORMS: Final = ("manylinux_2_28_x86_64", "manylinux_2_28_aarch64")
DEFAULT_INTERPRETERS: Final = ("3.12", "3.13")
PROJECT_LICENCE: Final = "MIT"
NOASSERTION: Final = "NOASSERTION"
MODELS_SOURCE: Final = Path("deploy/bundle/models.json")
PROFILE_SOURCE: Final = Path("src/codekavach/config/builtin_profiles/airgapped.toml")
# Licence and notice of each kind of mirrored source, keyed by the snapshot.json name prefix.
MIRROR_LICENCES: Final = {"osv": "CC-BY-4.0", "kev": "CC0-1.0", "epss": NOASSERTION}
_REQUIREMENT = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==(?P<version>[^\s;\\]+)"
)
_HASH = re.compile(r"--hash=sha256:(?P<digest>[0-9a-f]{64})")


class BundleError(RuntimeError):
    """The bundle cannot be built as asked; the message says what is missing."""


@dataclass(frozen=True)
class Requirement:
    """One pinned line of ``requirements.txt``."""

    name: str
    version: str
    hashes: frozenset[str]
    marker: str | None = None

    def applies(self, platform: str, interpreter: str) -> bool:
        if self.marker is None:
            return True
        return Marker(self.marker).evaluate(target_environment(platform, interpreter))


@dataclass(frozen=True)
class WheelSet:
    """The wheels selected for one interpreter and platform."""

    interpreter: str
    platform: str
    wheels: tuple[Path, ...] = field(default=())

    @property
    def directory(self) -> str:
        return wheel_set_name(self.interpreter, self.platform)


def wheel_set_name(interpreter: str, platform: str) -> str:
    return f"cp{interpreter.replace('.', '')}-{platform}"


def _version_tuple(interpreter: str) -> tuple[int, int]:
    match = re.fullmatch(r"3\.(\d+)", interpreter)
    if match is None:
        raise BundleError(f"interpreter {interpreter!r} is not a CPython 3.x minor version")
    return 3, int(match.group(1))


def platform_tags(platform: str) -> list[str]:
    """Platform tags a wheel may carry to install on ``platform``, most specific first."""
    linux = re.fullmatch(r"(manylinux|musllinux)_(\d+)_(\d+)_(\w+)", platform)
    if linux:
        kind, major, minor, arch = (
            linux.group(1),
            int(linux.group(2)),
            int(linux.group(3)),
            linux.group(4),
        )
        lowest = 5 if kind == "manylinux" else 1
        tags: list[str] = []
        for glibc in range(minor, lowest - 1, -1):
            tags.append(f"{kind}_{major}_{glibc}_{arch}")
            if kind == "manylinux" and major == 2:  # the PEP 600 aliases of the legacy tags
                legacy = {17: "manylinux2014", 12: "manylinux2010", 5: "manylinux1"}.get(glibc)
                if legacy and (glibc == 17 or arch in {"x86_64", "i686"}):
                    tags.append(f"{legacy}_{arch}")
        return tags
    mac = re.fullmatch(r"macosx_(\d+)_(\d+)_(\w+)", platform)
    if mac:
        major, arch = int(mac.group(1)), mac.group(3)
        versions = [(m, 0) for m in range(major, 10, -1)] + [(10, m) for m in range(16, 8, -1)]
        if major == 10:
            versions = [(10, m) for m in range(int(mac.group(2)), 8, -1)]
        return [f"macosx_{a}_{b}_{kind}" for a, b in versions for kind in (arch, "universal2")]
    return [platform]


def supported_tags(platform: str, interpreter: str) -> list[Tag]:
    """Every wheel tag that installs on CPython ``interpreter`` at ``platform``, best first."""
    version = _version_tuple(interpreter)
    platforms = platform_tags(platform)
    return [
        *cpython_tags(python_version=version, platforms=platforms),
        *compatible_tags(
            python_version=version, interpreter=f"cp{version[0]}{version[1]}", platforms=platforms
        ),
    ]


def target_environment(platform: str, interpreter: str) -> dict[str, str]:
    """The marker environment of the target, so a requirement is kept only where it applies."""
    if platform.startswith(("manylinux", "musllinux", "linux")):
        system, sys_platform, os_name = "Linux", "linux", "posix"
    elif platform.startswith("macosx"):
        system, sys_platform, os_name = "Darwin", "darwin", "posix"
    elif platform.startswith("win"):
        system, sys_platform, os_name = "Windows", "win32", "nt"
    else:
        raise BundleError(f"platform {platform!r} is not a linux, macOS or Windows wheel tag")
    arch = platform.rsplit("_", 1)[-1] if not platform.startswith("win") else platform[4:]
    machine = {"amd64": "AMD64", "aarch64": "aarch64", "arm64": "arm64"}.get(arch, arch)
    if platform.startswith("macosx") and arch == "universal2":
        machine = "arm64"
    return {
        "implementation_name": "cpython",
        "implementation_version": f"{interpreter}.0",
        "os_name": os_name,
        "platform_machine": machine,
        "platform_python_implementation": "CPython",
        "platform_release": "",
        "platform_system": system,
        "platform_version": "",
        "python_full_version": f"{interpreter}.0",
        "python_version": interpreter,
        "sys_platform": sys_platform,
        "extra": "",
    }


def parse_requirements(text: str) -> list[Requirement]:
    """The pinned requirements of a ``uv export --format requirements-txt`` file."""
    joined = re.sub(r"\\\n", " ", text)
    found = []
    for raw in joined.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        match = _REQUIREMENT.match(line)
        if match is None:
            raise BundleError(f"requirement {line.split()[0]!r} is not pinned with ==")
        hashes = frozenset(m.group("digest") for m in _HASH.finditer(line))
        if not hashes:
            raise BundleError(f"requirement {match.group('name')} has no --hash; use uv export")
        marker = line.split(";", 1)[1].split("--hash", 1)[0].strip() if ";" in line else None
        found.append(
            Requirement(match.group("name"), match.group("version"), hashes, marker or None)
        )
    return found


def select_wheels(
    requirements: Iterable[Requirement], wheelhouse: Iterable[Path], platform: str, interpreter: str
) -> list[Path]:
    """One wheel per applicable requirement for the set, chosen by tag priority.

    A requirement with no compatible wheel, or whose only compatible wheels have a hash the
    requirement does not list, fails loudly: a fallback to a source build would change what runs.
    """
    ranking = {tag: rank for rank, tag in enumerate(supported_tags(platform, interpreter))}
    available: dict[tuple[str, str], list[tuple[int, Path]]] = {}
    for path in wheelhouse:
        try:
            name, version, _build, tags = parse_wheel_filename(path.name)
        except ValueError:
            continue
        best = min((ranking[tag] for tag in tags if tag in ranking), default=None)
        if best is not None:
            available.setdefault((name, str(version)), []).append((best, path))
    chosen: list[Path] = []
    missing: list[str] = []
    for requirement in requirements:
        if not requirement.applies(platform, interpreter):
            continue
        key = (canonicalize_name(requirement.name), requirement.version)
        candidates = sorted(available.get(key, []), key=lambda item: (item[0], item[1].name))
        if not candidates:
            missing.append(f"{requirement.name}=={requirement.version}")
            continue
        for _rank, path in candidates:
            if file_sha256(path) in requirement.hashes:
                chosen.append(path)
                break
        else:
            raise BundleError(
                f"{candidates[0][1].name}: sha256 is not one of the hashes requirements.txt "
                f"records for {requirement.name}=={requirement.version}"
            )
    if missing:
        raise BundleError(f"no wheel for CPython {interpreter} on {platform}: {', '.join(missing)}")
    return chosen


def wheel_licence(wheel: Path) -> str:
    """The SPDX expression a wheel's metadata declares, or NOASSERTION."""
    try:
        with zipfile.ZipFile(wheel) as archive:
            name = next(n for n in archive.namelist() if n.endswith(".dist-info/METADATA"))
            metadata = email.parser.Parser().parsestr(archive.read(name).decode("utf-8", "replace"))
    except (OSError, StopIteration, zipfile.BadZipFile, KeyError):
        return NOASSERTION
    expression = metadata.get("License-Expression")
    if expression:
        return str(expression).strip()
    short = str(metadata.get("License") or "").strip()
    if (
        short
        and "\n" not in short
        and len(short) <= 40
        and re.fullmatch(r"[A-Za-z0-9.+()\- ]+", short)
    ):
        return short
    for classifier in metadata.get_all("Classifier") or []:
        if classifier.startswith("License :: OSI Approved :: "):
            return _CLASSIFIERS.get(classifier.rsplit(" :: ", 1)[1], NOASSERTION)
    return NOASSERTION


_CLASSIFIERS: Final = {
    "MIT License": "MIT",
    "BSD License": "BSD-3-Clause",
    "Apache Software License": "Apache-2.0",
    "ISC License (ISCL)": "ISC",
    "Python Software Foundation License": "PSF-2.0",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
}


Resolver = Callable[[Path, str, str, Path], None]


def pip_download(requirements: Path, platform: str, interpreter: str, dest: Path) -> None:
    """Download the binary wheels of one set with pip (connected machine only)."""
    command = [
        sys.executable,
        "-m",
        "pip",
        "download",
        "--quiet",
        "--no-deps",
        "--only-binary=:all:",
        "--implementation",
        "cp",
        "--python-version",
        interpreter,
        "--timeout",
        "120",
        "--retries",
        "5",
        "-r",
        str(requirements),
        "-d",
        str(dest),
    ]
    for tag in platform_tags(platform):
        command += ["--platform", tag]
    try:
        subprocess.run(command, check=True)
    except FileNotFoundError as error:
        raise BundleError(f"cannot run pip ({error}); try `uv run --with pip`") from error
    except subprocess.CalledProcessError as error:
        raise BundleError(
            f"pip download failed for {wheel_set_name(interpreter, platform)}"
        ) from error


def _uv() -> str:
    found = shutil.which("uv")
    if found is None:
        raise BundleError("uv is not on PATH; it resolves the locked requirements")
    return found


def _export_requirements(root: Path) -> str:
    command = [
        _uv(),
        "export",
        "--locked",
        "--no-dev",
        "--all-extras",
        "--no-emit-project",
        "--format",
        "requirements-txt",
    ]
    try:
        done = subprocess.run(command, cwd=root, check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise BundleError(f"uv export failed: {error}") from error
    return done.stdout


def _build_project_wheel(root: Path, dest: Path) -> Path:
    try:
        subprocess.run(
            [_uv(), "build", "--wheel", "--out-dir", str(dest)],
            cwd=root,
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise BundleError(f"uv build failed: {error}") from error
    (wheel,) = sorted(dest.glob("codekavach-*.whl"))
    return wheel


def project_version(root: Path) -> str:
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def _copy_tree(source: Path, dest: Path) -> None:
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store")
    shutil.copytree(source, dest, ignore=ignore, symlinks=False)


@dataclass(frozen=True)
class _Classified:
    licence: str
    notice: str | None = None


def _classifier(stage: Path, root: Path) -> Callable[[str], _Classified]:
    """Licence and notice per bundle path."""
    mirror: dict[str, str] = {}
    snapshot = stage / "sca" / "snapshot.json"
    if snapshot.is_file():
        for name, entry in (
            json.loads(snapshot.read_text(encoding="utf-8")).get("files", {}).items()
        ):
            mirror[f"sca/{entry.get('path', '')}"] = name
    retrieved = ""
    sources = root / "data" / "SOURCES.yaml"
    if sources.is_file():
        found = re.search(r'^retrieved:\s*"?([0-9-]+)"?', sources.read_text(encoding="utf-8"), re.M)
        retrieved = found.group(1) if found else ""
    data_notice = "Identifiers and short titles from the sources listed in data/SOURCES.yaml" + (
        f", retrieved {retrieved}" if retrieved else ""
    )

    def classify(path: str) -> _Classified:
        if path.startswith("wheels/") and path.endswith(".whl"):
            return _Classified(wheel_licence(stage / path))
        if path in mirror:
            name = mirror[path]
            kind = name.split(":", 1)[0]
            entry = json.loads(snapshot.read_text(encoding="utf-8"))["files"][name]
            notice = str(entry.get("notice") or "") or None
            dated = f"{notice} (snapshot {entry.get('date')})" if notice else None
            return _Classified(MIRROR_LICENCES.get(kind, NOASSERTION), dated)
        if path.startswith("data/"):
            return _Classified(PROJECT_LICENCE, data_notice)
        if path.startswith("image/"):
            return _Classified(NOASSERTION, "Server image; its licence manifest is in the image")
        return _Classified(PROJECT_LICENCE)

    return classify


def _write_models(stage: Path, root: Path) -> None:
    source = root / MODELS_SOURCE
    data = json.loads(source.read_text(encoding="utf-8")) if source.is_file() else {"models": []}
    target = stage / MODELS_NAME
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"models": data.get("models", [])}, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "Model weights are never shipped in this bundle.",
        "",
        "Pull a listed weight on a connected machine, copy it here, and install it with",
        "  ./install.sh --model FILE        (or .\\install.ps1 -Model FILE)",
        "The installers refuse any file whose sha256 is not in MODELS.json, and any file that is",
        "not GGUF or safetensors.",
        "",
    ]
    for entry in data.get("models", []):
        lines += [
            f"{entry['name']} ({entry['licence']}, {entry['format']})",
            f"  {entry['pull']}",
            "",
        ]
    if not data.get("models"):
        lines.append("No weight is listed yet, so every weight file is refused.")
    (target.parent / "README.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _stage_wheels(
    stage: Path,
    *,
    pinned: Sequence[Requirement],
    sets: Sequence[tuple[str, str]],
    wheelhouse: Path | None,
    resolver: Resolver,
    scratch: Path,
) -> None:
    for interpreter, platform in sets:
        name = wheel_set_name(interpreter, platform)
        house = wheelhouse
        if house is None:
            house = scratch / name
            house.mkdir()
            resolver(stage / "wheels" / "requirements.txt", platform, interpreter, house)
        target = stage / "wheels" / name
        target.mkdir()
        for wheel in select_wheels(pinned, sorted(house.glob("*.whl")), platform, interpreter):
            shutil.copy2(wheel, target / wheel.name)


def _stage_content(stage: Path, root: Path, osv_mirror: Path | None, *, require_osv: bool) -> None:
    for part in ("rules", "data"):
        _copy_tree(root / part, stage / part)
    _copy_tree(root / "fixtures" / "kavachbank", stage / "fixtures" / "kavachbank")
    if osv_mirror is not None and (osv_mirror / "snapshot.json").is_file():
        _copy_tree(osv_mirror, stage / "sca")
    elif require_osv:
        raise BundleError(
            "no OSV mirror snapshot: run `codekavach sca update` first, pass --osv-mirror DIR, "
            "or --no-osv to build without advisories"
        )
    if (root / "site" / "index.html").is_file():
        _copy_tree(root / "site", stage / "docs")


def _stage_installers(stage: Path, root: Path, image: Path | None) -> None:
    (stage / "profile").mkdir()
    shutil.copy2(root / PROFILE_SOURCE, stage / "profile" / "airgapped.toml")
    (stage / "compose").mkdir()
    compose = root / "deploy" / "compose" / "docker-compose.yml"
    if not compose.is_file():
        compose = root / "docker-compose.yml"
    shutil.copy2(compose, stage / "compose" / "docker-compose.yml")
    shutil.copy2(root / ".env.example", stage / "compose" / ".env.example")
    if image is not None:
        (stage / "image").mkdir()
        shutil.copy2(image, stage / "image" / image.name)
    for installer in ("install.sh", "install.ps1"):
        shutil.copy2(root / "deploy" / "bundle" / installer, stage / installer)
    (stage / "install.sh").chmod(0o755)
    (stage / "tools").mkdir()
    shutil.copy2(
        root / "tools" / "bundle" / "verify_bundle.py", stage / "tools" / "verify_bundle.py"
    )


def write_manifest(
    stage: Path,
    root: Path,
    *,
    version: str,
    built: str,
    interpreters: Sequence[str],
    platforms: Sequence[str],
) -> BundleManifest:
    """List every file of ``stage`` in MANIFEST.json and SHA256SUMS."""
    classify = _classifier(stage, root)
    components = []
    for path in bundle_files(stage):
        file = stage / path
        kind = classify(path)
        components.append(
            Component(
                path, file_sha256(file), file.stat().st_size, kind.licence, "bundled", kind.notice
            )
        )
    manifest = BundleManifest(
        tool_version=version,
        built=built,
        interpreters=tuple(interpreters),
        platforms=tuple(platforms),
        components=tuple(components),
    )
    (stage / MANIFEST_NAME).write_text(manifest.dumps(), encoding="utf-8")
    (stage / SUMS_NAME).write_text(
        "".join(f"{c.sha256}  {c.path}\n" for c in manifest.components), encoding="utf-8"
    )
    return manifest


def build_bundle(
    out: Path,
    *,
    platforms: Sequence[str],
    interpreters: Sequence[str],
    include_models: bool = False,
    wheelhouse: Path | None = None,
    requirements: Path | None = None,
    project_wheel: Path | None = None,
    osv_mirror: Path | None = None,
    require_osv: bool = True,
    image: Path | None = None,
    root: Path = REPO_ROOT,
    today: dt.date | None = None,
    resolver: Resolver = pip_download,
) -> BundleManifest:
    """Assemble the bundle under ``out`` and return its manifest (also written as MANIFEST.json).

    ``wheelhouse``, ``requirements`` and ``project_wheel`` replace the network steps (pip
    download, uv export, uv build) with files already at hand.
    """
    if not platforms or not interpreters:
        raise BundleError("give at least one platform and one interpreter")
    for interpreter in interpreters:
        _version_tuple(interpreter)
    version = project_version(root)
    stage = out / f"codekavach-airgapped-{version}"
    if stage.exists():
        shutil.rmtree(stage)
    (stage / "wheels").mkdir(parents=True)
    text = requirements.read_text(encoding="utf-8") if requirements else _export_requirements(root)
    pinned = parse_requirements(text)
    (stage / "wheels" / "requirements.txt").write_text(text, encoding="utf-8")
    sets = [(interpreter, platform) for interpreter in interpreters for platform in platforms]
    with tempfile.TemporaryDirectory(prefix="codekavach-bundle-") as scratch:
        wheel = project_wheel or _build_project_wheel(root, Path(scratch) / "project")
        shutil.copy2(wheel, stage / "wheels" / wheel.name)
        _stage_wheels(
            stage,
            pinned=pinned,
            sets=sets,
            wheelhouse=wheelhouse,
            resolver=resolver,
            scratch=Path(scratch),
        )
    _stage_content(stage, root, osv_mirror, require_osv=require_osv)
    if include_models:
        _write_models(stage, root)
    _stage_installers(stage, root, image)
    return write_manifest(
        stage,
        root,
        version=version,
        built=(today or dt.datetime.now(dt.UTC).date()).isoformat(),
        interpreters=interpreters,
        platforms=platforms,
    )


def pack(stage: Path) -> Path:
    """``<stage>.tar.gz`` with a ``.sha256`` file beside it."""
    archive = stage.with_name(stage.name + ".tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(stage, arcname=stage.name)
    archive.with_name(archive.name + ".sha256").write_text(
        f"{file_sha256(archive)}  {archive.name}\n", encoding="utf-8"
    )
    return archive


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "dist" / "bundle")
    parser.add_argument("--platform", action="append", dest="platforms")
    parser.add_argument("--python", action="append", dest="interpreters")
    parser.add_argument("--include-models", action="store_true")
    parser.add_argument("--wheelhouse", type=Path)
    parser.add_argument("--requirements", type=Path)
    parser.add_argument("--project-wheel", type=Path)
    parser.add_argument("--osv-mirror", type=Path)
    parser.add_argument("--no-osv", action="store_true")
    parser.add_argument("--image", type=Path)
    parser.add_argument("--pack", action="store_true", help="also write <bundle>.tar.gz")
    args = parser.parse_args(argv)
    mirror = args.osv_mirror
    if mirror is None and not args.no_osv:
        from codekavach.analysis.sca.advisories import default_mirror_dir  # noqa: PLC0415

        mirror = default_mirror_dir()
    try:
        manifest = build_bundle(
            args.out,
            platforms=args.platforms or DEFAULT_PLATFORMS,
            interpreters=args.interpreters or DEFAULT_INTERPRETERS,
            include_models=args.include_models,
            wheelhouse=args.wheelhouse,
            requirements=args.requirements,
            project_wheel=args.project_wheel,
            osv_mirror=mirror,
            require_osv=not args.no_osv,
            image=args.image,
        )
    except BundleError as error:
        print(f"bundle not built: {error}", file=sys.stderr)
        return 1
    stage = args.out / f"codekavach-airgapped-{manifest.tool_version}"
    size = sum(component.size for component in manifest.components)
    print(f"{stage}: {len(manifest.components)} components, {size / 1e6:.1f} MB")
    if args.pack:
        print(f"packed: {pack(stage)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
