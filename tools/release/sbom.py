"""Write the bill of materials of a release: what an installation of it contains (E39-01).

Usage::

    python -m tools.release.sbom DIR [--spec spdx]

It lists the Python packages that ``codekavach[all]`` installs, on every platform, and the npm
packages compiled into the dashboard, each at the version of the lock files and with the licence
that ``NOTICE.md`` names. The two formats are those CodeKavach writes for the code it scans, made by
the same functions: CycloneDX 1.5, and SPDX 2.3 on request. The document names the sha256 of the
wheel and the source archive beside it, so it belongs to those files and no others.
"""

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
import tomllib
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final, Literal

from tools.release.build import REPO_ROOT, BuildError, sha256
from tools.release.notices import dashboard_packages, python_packages

from codekavach.analysis.sca.manifests import build_graph
from codekavach.analysis.sca.model import DependencyGraph
from codekavach.analysis.sca.sbom import to_cyclonedx, to_spdx

Spec = Literal["cyclonedx", "spdx"]
SUFFIX: Final[dict[Spec, str]] = {"cyclonedx": "cdx.json", "spdx": "spdx.json"}
_MANIFESTS: Final = ("pyproject.toml", "uv.lock", "ui/package.json", "ui/package-lock.json")
_EXPRESSION: Final = re.compile(r" (?:OR|AND|WITH) ")


def _name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def contents(root: Path = REPO_ROOT) -> DependencyGraph:
    """The packages of an installation with every extra, and those in the dashboard."""
    table = tomllib.loads((root / "tools/release/third_party.toml").read_text(encoding="utf-8"))
    python = {_name(k): v for k, v in python_packages(table["elsewhere"]).items()}
    npm = dashboard_packages(root)
    files = {name: (root / name).read_text(encoding="utf-8") for name in _MANIFESTS}
    graph, failed = build_graph(files)
    if failed:
        raise BuildError(f"cannot read {', '.join(failed)}")
    kept = []
    for dep in graph.dependencies:
        licence = python.get(_name(dep.name)) if dep.ecosystem == "PyPI" else npm.get(dep.name)
        if licence is not None:
            kept.append(dep.evolve(licence_ids=(licence,), scope="runtime"))
    listed = {(d.ecosystem, _name(d.name) if d.ecosystem == "PyPI" else d.name) for d in kept}
    wanted = {("PyPI", name) for name in python} | {("npm", name) for name in npm}
    if missing := sorted(name for _, name in wanted - listed):
        raise BuildError(f"no locked version for {', '.join(missing)}")
    purls = {d.purl for d in kept}
    edges = tuple(e for e in graph.edges if purls.issuperset(e))
    return DependencyGraph(dependencies=tuple(kept), edges=edges, manifests=graph.manifests)


def _artefacts(dist_dir: Path, version: str) -> list[Path]:
    found = [
        *dist_dir.glob(f"codekavach-{version}-*.whl"),
        *dist_dir.glob(f"codekavach-{version}.tar.gz"),
    ]
    if len(found) != 2:
        raise BuildError(f"{dist_dir} does not hold the wheel and the source archive of {version}")
    return found


def document(
    graph: DependencyGraph, files: Sequence[Path], version: str, spec: Spec, epoch: int
) -> Any:
    """The bill of materials as data; the same input always gives the same document."""
    when = datetime.datetime.fromtimestamp(epoch, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    digests = {path.name: sha256(path) for path in sorted(files)}
    if spec == "spdx":
        data = to_spdx(graph, "codekavach")
        seed = hashlib.sha256(json.dumps([data["packages"], digests]).encode()).hexdigest()
        data["documentNamespace"] = f"https://codekavach.invalid/spdx/{uuid.UUID(seed[:32])}"
        data["creationInfo"]["created"] = when
        root = next(p for p in data["packages"] if p["SPDXID"] == "SPDXRef-Application")
        root["versionInfo"] = version
        root["licenseDeclared"] = "MIT"
        root["checksums"] = [
            {"algorithm": "SHA256", "checksumValue": digest} for digest in digests.values()
        ]
        return data
    data = to_cyclonedx(graph, "codekavach")
    data["metadata"]["timestamp"] = when
    for component in data["components"]:
        named = component["licenses"][0]["license"]
        if _EXPRESSION.search(text := named.get("id") or named["name"]):
            component["licenses"] = [{"expression": text}]
    data["metadata"]["component"].update(
        version=version,
        purl=f"pkg:pypi/codekavach@{version}",
        licenses=[{"license": {"id": "MIT"}}],
        externalReferences=[
            {
                "type": "distribution",
                "url": name,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }
            for name, digest in digests.items()
        ],
    )
    direct = sorted({d.purl for d in graph.dependencies if d.direct})
    data["dependencies"].insert(0, {"ref": "root", "dependsOn": direct})
    seed = hashlib.sha256(json.dumps(data["metadata"]).encode()).hexdigest()
    data["serialNumber"] = f"urn:uuid:{uuid.UUID(seed[:32])}"
    return data


def build_sbom(
    dist_dir: Path, out: Path, *, spec: Spec = "cyclonedx", root: Path = REPO_ROOT
) -> Path:
    """Write the bill of materials for the wheel and the source archive in ``dist_dir``."""
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version = str(project["version"])
    epoch = subprocess.run(
        ["git", "log", "-1", "--format=%ct"],  # noqa: S607
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    data = document(contents(root), _artefacts(dist_dir, version), version, spec, int(epoch))
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return out


def main(argv: Sequence[str] | None = None) -> int:
    """Write the document beside the artefacts it describes."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--spec", choices=sorted(SUFFIX), default="cyclonedx")
    args = parser.parse_args(argv)
    try:
        out = args.directory / f"codekavach.{SUFFIX[args.spec]}"
        build_sbom(args.directory, out, spec=args.spec)
    except BuildError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    sys.stdout.write(f"wrote {out.name}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
