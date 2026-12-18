"""Build-time licence gate of the container images (E39-02, INSIGHTS.md section 6.2 item 3).

Run as a build stage::

    python licence_gate.py --manifest licences.toml --present /licence-gate/present --require

``--present`` is a directory holding one empty marker file per component that an earlier stage
installed, named after the component. The gate exits 1, naming each problem, when a present
component has no manifest entry, is not ``mode = "bundled"``, or has ``hosted = false`` in the
hosted variant; with ``--require`` a missing ``required = true`` component fails too. On success
it writes the accepted list to ``--out``, which the final stage copies, so the gate stage cannot
be skipped by BuildKit.

Standard library only: it runs in the bare Python base image.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

MODES = ("bundled", "client-installed", "evaluation-only")
VARIANTS = ("standard", "hosted")


class ManifestError(ValueError):
    """The licence manifest itself is malformed."""


@dataclass(frozen=True)
class Component:
    """One entry of the licence manifest."""

    name: str
    licence: str
    mode: str
    hosted: bool
    required: bool = False


def load_manifest(path: Path) -> dict[str, Component]:
    """Parse ``licences.toml``; raises ``ManifestError`` naming the first bad entry."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    entries = data.get("components")
    if not isinstance(entries, dict) or not entries:
        raise ManifestError(f"{path}: no [components.<name>] tables")
    manifest: dict[str, Component] = {}
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            raise ManifestError(f"{name}: not a table")
        licence, mode, hosted = entry.get("licence"), entry.get("mode"), entry.get("hosted")
        if not isinstance(licence, str) or not licence.strip():
            raise ManifestError(f"{name}: licence must be an SPDX expression")
        if mode not in MODES:
            raise ManifestError(f"{name}: mode must be one of {', '.join(MODES)}")
        if not isinstance(hosted, bool):
            raise ManifestError(f"{name}: hosted must be true or false")
        required = entry.get("required", False)
        if not isinstance(required, bool):
            raise ManifestError(f"{name}: required must be true or false")
        if required and mode != "bundled":
            raise ManifestError(f"{name}: a required component must be bundled")
        manifest[name] = Component(name, licence, str(mode), hosted, required)
    return manifest


def present_components(directory: Path) -> list[str]:
    """The component names marked present (one file per name; hidden files ignored)."""
    if not directory.is_dir():
        return []
    return sorted(p.name for p in directory.iterdir() if p.is_file() and not p.name.startswith("."))


def check(
    manifest: dict[str, Component],
    present: list[str],
    *,
    variant: str = "standard",
    require: bool = False,
) -> list[str]:
    """Every reason the image may not be built; empty when it may."""
    if variant not in VARIANTS:
        return [f"unknown variant {variant!r} (expected {' or '.join(VARIANTS)})"]
    problems: list[str] = []
    for name in present:
        component = manifest.get(name)
        if component is None:
            problems.append(
                f"{name}: present in the image but has no entry in the licence manifest"
            )
            continue
        if component.mode != "bundled":
            problems.append(
                f"{name}: present in the image but its mode is {component.mode} "
                f"({component.licence}); only bundled components may be baked in"
            )
        if variant == "hosted" and not component.hosted:
            problems.append(
                f"{name}: hosted = false ({component.licence}) but this is the hosted variant"
            )
    if require:
        problems.extend(
            f"{name}: required component missing from the image"
            for name, component in sorted(manifest.items())
            if component.required and name not in present
        )
    return problems


def main(argv: list[str] | None = None) -> int:
    """Command line entry point; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--present", type=Path, required=True)
    parser.add_argument("--variant", default="standard", choices=VARIANTS)
    parser.add_argument(
        "--require", action="store_true", help="fail when a required component is missing"
    )
    parser.add_argument("--out", type=Path, help="write the accepted component list here")
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
    except (OSError, ManifestError, tomllib.TOMLDecodeError) as error:
        sys.stderr.write(f"licence gate: {error}\n")
        return 1
    present = present_components(args.present)
    problems = check(manifest, present, variant=args.variant, require=args.require)
    if problems:
        sys.stderr.write(f"licence gate ({args.variant}): the image may not be built\n")
        for problem in problems:
            sys.stderr.write(f"  - {problem}\n")
        return 1
    lines = [f"{name}\t{manifest[name].licence}\t{manifest[name].mode}" for name in present]
    report = "\n".join([f"# licence gate passed, variant {args.variant}", *lines]) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
    sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
