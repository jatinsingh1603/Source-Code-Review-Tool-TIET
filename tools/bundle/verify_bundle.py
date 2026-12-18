"""Verify an air-gapped bundle against its manifest (E39-02).

Usage::

    python tools/bundle/verify_bundle.py BUNDLE_DIR [--json]
    python tools/bundle/verify_bundle.py BUNDLE_DIR --model WEIGHTS_FILE

The first form checks ``MANIFEST.json`` (its shape, as ``deploy/bundle/MANIFEST.schema.json``
describes it) and then every listed component: the path stays inside the bundle, the file exists,
and its size and sha256 match. A file in the bundle that the manifest does not list is a problem
too, because nothing unlisted may ride along to an offline machine. Exit status 0 means the bundle
verified, 1 that it did not.

The second form checks one model weight file against the bundle's checksum list: the file must be
GGUF or safetensors and its sha256 must be listed, otherwise the exit status is 1. The installers
call it before they copy any weight file.

Standard library only: this runs on the offline machine before anything is installed.
"""

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Final

BUNDLE_VERSION: Final = 1
MANIFEST_NAME: Final = "MANIFEST.json"
SUMS_NAME: Final = "SHA256SUMS"
MODELS_NAME: Final = "models/MODELS.json"
# Files that describe the bundle rather than belong to it, so the manifest cannot list them.
SELF_FILES: Final = frozenset({MANIFEST_NAME, SUMS_NAME})
MODES: Final = ("bundled", "client-installed", "evaluation-only")
MODEL_FORMATS: Final = {".gguf": "gguf", ".safetensors": "safetensors"}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_CHUNK = 1 << 20


class ManifestError(ValueError):
    """The manifest does not have the shape the schema describes."""


@dataclass(frozen=True)
class Component:
    """One file of the bundle."""

    path: str
    sha256: str
    size: int
    licence: str
    mode: str = "bundled"
    notice: str | None = None

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        if self.notice is None:
            del data["notice"]
        return data


@dataclass(frozen=True)
class ModelWeight:
    """One permitted model weight file: never shipped, only its checksum and where to get it."""

    name: str
    file: str
    format: str
    sha256: str
    licence: str
    pull: str
    size: int | None = None

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        if self.size is None:
            del data["size"]
        return data


@dataclass(frozen=True)
class BundleManifest:
    """``MANIFEST.json`` of a bundle."""

    tool_version: str
    built: str
    interpreters: tuple[str, ...]
    platforms: tuple[str, ...]
    components: tuple[Component, ...]
    bundle_version: int = BUNDLE_VERSION

    def to_json(self) -> dict[str, Any]:
        return {
            "bundle_version": self.bundle_version,
            "tool_version": self.tool_version,
            "built": self.built,
            "interpreters": list(self.interpreters),
            "platforms": list(self.platforms),
            "components": [component.to_json() for component in self.components],
        }

    def dumps(self) -> str:
        return json.dumps(self.to_json(), indent=2, sort_keys=False) + "\n"

    @classmethod
    def from_json(cls, data: object) -> "BundleManifest":
        problems = manifest_problems(data)
        if problems:
            raise ManifestError("; ".join(problems))
        assert isinstance(data, Mapping)  # noqa: S101 - manifest_problems checked it
        return cls(
            bundle_version=int(data["bundle_version"]),
            tool_version=str(data["tool_version"]),
            built=str(data["built"]),
            interpreters=tuple(data["interpreters"]),
            platforms=tuple(data["platforms"]),
            components=tuple(Component(**entry) for entry in data["components"]),
        )

    @classmethod
    def loads(cls, text: str) -> "BundleManifest":
        return cls.from_json(json.loads(text))


@dataclass
class VerificationReport:
    """What ``verify_bundle`` found. ``ok`` is true only when ``problems`` is empty."""

    bundle: Path
    checked: int = 0
    problems: list[str] = field(default_factory=list)
    manifest: BundleManifest | None = None

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_json(self) -> dict[str, Any]:
        return {
            "bundle": str(self.bundle),
            "ok": self.ok,
            "checked": self.checked,
            "problems": self.problems,
        }


_COMPONENT_KEYS: Final = {"path", "sha256", "size", "licence", "mode", "notice"}
_COMPONENT_REQUIRED: Final = {"path", "sha256", "size", "licence", "mode"}
_TOP_KEYS: Final = {
    "bundle_version",
    "tool_version",
    "built",
    "interpreters",
    "platforms",
    "components",
}


def _strings(value: object) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(v, str) and v for v in value)


def safe_path(path: str) -> bool:
    """True for a relative POSIX path that stays inside the bundle."""
    if not path or "\\" in path or path.startswith("/") or re.match(r"[A-Za-z]:", path):
        return False
    parts = PurePosixPath(path).parts
    return bool(parts) and all(part not in {"", ".", ".."} for part in parts)


def _component_problems(index: int, entry: object) -> list[str]:
    where = f"components[{index}]"
    if not isinstance(entry, Mapping):
        return [f"{where} is not an object"]
    problems = [f"{where} has no {key}" for key in sorted(_COMPONENT_REQUIRED - entry.keys())]
    problems += [
        f"{where} has an unknown key {key}" for key in sorted(entry.keys() - _COMPONENT_KEYS)
    ]
    path = entry.get("path")
    if "path" in entry and not (isinstance(path, str) and safe_path(path)):
        problems.append(f"{where} path {path!r} leaves the bundle or is not relative")
    digest = entry.get("sha256")
    if "sha256" in entry and not (isinstance(digest, str) and _SHA256.fullmatch(digest)):
        problems.append(f"{where} sha256 is not 64 lower-case hex digits")
    size = entry.get("size")
    if "size" in entry and (isinstance(size, bool) or not isinstance(size, int) or size < 0):
        problems.append(f"{where} size is not a non-negative integer")
    if "licence" in entry and not (isinstance(entry["licence"], str) and entry["licence"]):
        problems.append(f"{where} licence is not an SPDX expression")
    if "mode" in entry and entry["mode"] not in MODES:
        problems.append(f"{where} mode {entry['mode']!r} is not one of {', '.join(MODES)}")
    if "notice" in entry and not isinstance(entry["notice"], str):
        problems.append(f"{where} notice is not a string")
    return problems


def manifest_problems(data: object) -> list[str]:
    """Every way ``data`` differs from ``deploy/bundle/MANIFEST.schema.json``."""
    if not isinstance(data, Mapping):
        return ["the manifest is not a JSON object"]
    problems = [f"the manifest has no {key}" for key in sorted(_TOP_KEYS - data.keys())]
    problems += [
        f"the manifest has an unknown key {key}" for key in sorted(data.keys() - _TOP_KEYS)
    ]
    if "bundle_version" in data and data["bundle_version"] != BUNDLE_VERSION:
        problems.append(f"bundle_version {data['bundle_version']!r} is not {BUNDLE_VERSION}")
    if "tool_version" in data and not (
        isinstance(data["tool_version"], str) and data["tool_version"]
    ):
        problems.append("tool_version is not a version string")
    if "built" in data and not (isinstance(data["built"], str) and _DATE.fullmatch(data["built"])):
        problems.append("built is not a YYYY-MM-DD date")
    for key in ("interpreters", "platforms"):
        if key in data and not _strings(data[key]):
            problems.append(f"{key} is not a non-empty list of strings")
    components = data.get("components")
    if "components" in data and not isinstance(components, list):
        problems.append("components is not a list")
    elif isinstance(components, list):
        seen: set[str] = set()
        for index, entry in enumerate(components):
            problems += _component_problems(index, entry)
            path = entry.get("path") if isinstance(entry, Mapping) else None
            if isinstance(path, str):
                if path in seen:
                    problems.append(f"components[{index}] repeats the path {path}")
                if path in SELF_FILES:
                    problems.append(f"components[{index}] lists {path}, which describes the bundle")
                seen.add(path)
    return problems


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def bundle_files(bundle: Path) -> list[str]:
    """Every regular file under ``bundle`` as a POSIX path, the self-describing files excepted."""
    found = []
    for path in sorted(bundle.rglob("*")):
        relative = path.relative_to(bundle).as_posix()
        if path.is_symlink():
            found.append(relative)  # reported: a link could point out of the bundle
        elif path.is_file() and relative not in SELF_FILES:
            found.append(relative)
    return found


def verify_bundle(bundle: Path) -> VerificationReport:
    """Check ``bundle`` (a directory) against its ``MANIFEST.json``."""
    report = VerificationReport(bundle)
    try:
        text = (bundle / MANIFEST_NAME).read_text(encoding="utf-8")
    except OSError as error:
        report.problems.append(f"{MANIFEST_NAME} cannot be read: {error.strerror or error}")
        return report
    try:
        manifest = BundleManifest.loads(text)
    except (json.JSONDecodeError, ManifestError) as error:
        report.problems.append(f"{MANIFEST_NAME} is not valid: {error}")
        return report
    report.manifest = manifest
    root = bundle.resolve()
    listed = set()
    for component in manifest.components:
        listed.add(component.path)
        report.checked += 1
        path = bundle / component.path
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            report.problems.append(f"{component.path}: a link, not a file in the bundle")
            continue
        if not path.is_file():
            report.problems.append(f"{component.path}: missing")
            continue
        size = path.stat().st_size
        if size != component.size:
            report.problems.append(f"{component.path}: size {size}, manifest says {component.size}")
        if file_sha256(path) != component.sha256:
            report.problems.append(f"{component.path}: sha256 does not match the manifest")
        if component.mode != "bundled":
            report.problems.append(f"{component.path}: distribution mode is {component.mode}")
    for extra in bundle_files(bundle):
        if extra not in listed:
            report.problems.append(f"{extra}: not listed in {MANIFEST_NAME}")
    return report


def load_models(bundle: Path) -> list[ModelWeight]:
    """The permitted weights of ``bundle``; empty when the bundle has no checksum list."""
    path = bundle / MODELS_NAME
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [ModelWeight(**entry) for entry in data.get("models", [])]


def check_model(weights: Path, models: Iterable[ModelWeight]) -> ModelWeight:
    """The listed entry that ``weights`` matches; ``ValueError`` names why it is refused."""
    kind = MODEL_FORMATS.get(weights.suffix.lower())
    if kind is None:
        raise ValueError(
            f"{weights.name}: only GGUF or safetensors weights are accepted, never pickled files"
        )
    digest = file_sha256(weights)
    for entry in models:
        if entry.sha256 == digest and entry.format == kind:
            return entry
    raise ValueError(f"{weights.name}: sha256 {digest} is not in the bundle's checksum list")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("bundle", type=Path, help="the unpacked bundle directory")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--model", type=Path, help="check one weight file against the list")
    args = parser.parse_args(argv)
    if args.model is not None:
        try:
            entry = check_model(args.model, load_models(args.bundle))
        except (OSError, ValueError) as error:
            print(f"refused: {error}", file=sys.stderr)
            return 1
        print(f"ok: {args.model.name} is {entry.name} ({entry.licence})")
        return 0
    report = verify_bundle(args.bundle)
    if args.json:
        print(json.dumps(report.to_json(), indent=2))
    else:
        for problem in report.problems:
            print(f"problem: {problem}")
        state = "verified" if report.ok else "did not verify"
        print(f"{report.bundle}: {report.checked} components checked, bundle {state}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
